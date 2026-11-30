/* Generic bounded, read-only archive callback probe. No filesystem extraction. */
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x030D0000
#define WIN32_LEAN_AND_MEAN
#include <Python.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <archive.h>
#include <archive_entry.h>
#ifdef _WIN32
#include <windows.h>
typedef HMODULE Library;
typedef FARPROC Symbol;
#define lookup GetProcAddress
#define unload FreeLibrary
#else
#include <dlfcn.h>
typedef void *Library;
typedef void *Symbol;
#define lookup dlsym
#define unload dlclose
#endif
#define CHUNK 4096
#define OUTPUT_CHUNK 1024
#define MAX_SOURCE 65536
#define PROBE_MAX_INPUT (512*1024)
#define MAX_OUTPUT 16384
#define MAX_MEMBER 8192
#define MAX_MEMBERS 8
#define MAX_READS 128
#define MAX_SEEKS 128

typedef struct {
    struct archive *(*make)(void);
    int (*filter)(struct archive *);
    int (*format)(struct archive *);
    int (*setseek)(struct archive *, archive_seek_callback *);
    int (*open)(struct archive *, void *, archive_open_callback *, archive_read_callback *, archive_skip_callback *, archive_close_callback *);
    int (*setread)(struct archive *, archive_read_callback *);
    int (*setdata)(struct archive *, void *);
    int (*appenddata)(struct archive *, void *);
    int (*open1)(struct archive *);
    int (*next)(struct archive *, struct archive_entry **);
    la_ssize_t (*data)(struct archive *, void *, size_t);
    int (*free)(struct archive *);
    const char *(*version)(void);
    const char *(*name)(struct archive_entry *);
    __LA_MODE_T (*type)(struct archive_entry *);
    la_int64_t (*size)(struct archive_entry *);
    int (*size_set)(struct archive_entry *);
    int (*encrypted)(struct archive_entry *);
    const char *(*hardlink)(struct archive_entry *);
    const char *(*symlink)(struct archive_entry *);
} Api;
typedef struct Source {
    struct Source *aggregate;
    int volume, multivolume, volume_reads;
    PyObject *reader, *held;
    int64_t length, pos, input, input_limit;
    int reads, seeks, failed;
} Source;
static int fail(Source *s, const char *message) {
    s->aggregate->failed=1;
    if(!PyErr_Occurred()) PyErr_SetString(PyExc_ValueError,message);
    return -1;
}
static la_ssize_t read_cb(struct archive *a, void *opaque, const void **buffer) {
    Source *s=(Source *)opaque; (void)a;
    *buffer=NULL;
    Source *budget=s->aggregate;
    if(budget->failed) return -1;
    if(s->pos==s->length) return 0;
    int64_t count=s->length-s->pos;
    if(count>CHUNK) count=CHUNK;
    if(budget->reads>=MAX_READS || count>budget->input_limit-budget->input) return fail(s,"source read budget exceeded");
    ++budget->reads; budget->input+=count; ++s->volume_reads;
    PyObject *b=s->multivolume
        ? PyObject_CallFunction(s->reader,"iLL",s->volume,(long long)s->pos,(long long)count)
        : PyObject_CallFunction(s->reader,"LL",(long long)s->pos,(long long)count);
    if(!b) return fail(s,"source callback failed");
    char *data=NULL; Py_ssize_t size=0;
    if(PyBytes_AsStringAndSize(b,&data,&size)<0 || size!=count) {
        Py_DECREF(b); return fail(s,"source callback returned a short or non-bytes read");
    }
    Py_XDECREF(s->held); s->held=b;
    s->pos+=count; *buffer=data; return (la_ssize_t)count;
}
static la_int64_t seek_cb(struct archive *a, void *opaque, la_int64_t offset, int whence) {
    Source *s=(Source *)opaque; (void)a;
    Source *budget=s->aggregate;
    if(budget->failed) return -1;
    if(budget->seeks>=MAX_SEEKS) return fail(s,"source seek budget exceeded");
    ++budget->seeks;
    int64_t base;
    if(whence==SEEK_SET) base=0;
    else if(whence==SEEK_CUR) base=s->pos;
    else if(whence==SEEK_END) base=s->length;
    else return fail(s,"invalid seek origin");
    if(offset < -base || offset > s->length-base) return fail(s,"seek outside source");
    s->pos=base+offset; return s->pos;
}
static Library load_library(PyObject *arg) {
#ifdef _WIN32
    Py_ssize_t n=0; wchar_t *path=PyUnicode_AsWideCharString(arg,&n);
    if(!path) return NULL;
    if(n<4 || !((path[0]>=L'A'&&path[0]<=L'Z')||(path[0]>=L'a'&&path[0]<=L'z')) || path[1]!=L':' || path[2]!=L'\\' || wcslen(path)!=(size_t)n) {
        PyMem_Free(path); PyErr_SetString(PyExc_ValueError,"absolute local DLL path required"); return NULL;
    }
    Library dll=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
    DWORD error=dll?0:GetLastError(); PyMem_Free(path);
    if(!dll) PyErr_SetFromWindowsErr((int)error);
    return dll;
#else
    /* Local prototype only; Windows uses the restricted loader above. */
    PyObject *encoded=PyUnicode_EncodeFSDefault(arg);
    if(!encoded) return NULL;
    const char *path=PyBytes_AsString(encoded);
    Library dll=path&&path[0]=='/'?dlopen(path,RTLD_NOW|RTLD_LOCAL):NULL;
    Py_DECREF(encoded);
    if(!dll) PyErr_SetString(PyExc_OSError,"local prototype library load failed");
    return dll;
#endif
}
static int safe_name(const char *name, size_t *len) {
    if(!name) return 0;
    size_t n=0; while(n<256 && name[n]) ++n;
    if(n==0||n==256||name[0]=='.'||name[n-1]=='.') return 0;
    for(size_t i=0;i<n;++i){unsigned char c=(unsigned char)name[i]; if(!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.')) return 0;}
    char base[5]={0}; size_t i=0; while(i<4 && i<n && name[i]!='.') {char c=name[i];base[i]=(c>='a'&&c<='z')?(char)(c-32):c;++i;}
    if(i==n || name[i]=='.') {if(!strcmp(base,"CON")||!strcmp(base,"PRN")||!strcmp(base,"AUX")||!strcmp(base,"NUL")||(i==4&&(!memcmp(base,"COM",3)||!memcmp(base,"LPT",3))&&base[3]>='0'&&base[3]<='9')) return 0;}
    *len=n; return 1;
}
/* Sink callbacks are synchronous. No receipt or success is implied by an end
   event: the caller must abort on ANY exception, and only finish after return. */
static int emit(Source *source, PyObject *sink, const char *event, PyObject *value) {
    PyObject *ack=PyObject_CallFunction(sink,"sO",event,value);
    if(!ack) return fail(source,"output sink callback failed");
    if(ack!=Py_None){Py_DECREF(ack);return fail(source,"output sink must return None");}
    Py_DECREF(ack);
    return 0;
}
static PyObject *read_archive_impl(PyObject *args, int streaming) {
    PyObject *path,*reader,*members=NULL,*seen=NULL,*result=NULL,*volumes=Py_None,*sink=NULL;
    const char *format; long long length,out_limit,in_limit;
    if(streaming){
        if(!PyArg_ParseTuple(args,"OOsLLLO|O",&path,&reader,&format,&length,&out_limit,&in_limit,&sink,&volumes)) return NULL;
        if(!PyCallable_Check(sink)){PyErr_SetString(PyExc_ValueError,"callable output sink required");return NULL;}
    }else if(!PyArg_ParseTuple(args,"OOsLLL|O",&path,&reader,&format,&length,&out_limit,&in_limit,&volumes)) return NULL;
    if(!PyCallable_Check(reader)||length<=0||length>MAX_SOURCE||out_limit<0||out_limit>MAX_OUTPUT||in_limit<=0||in_limit>PROBE_MAX_INPUT) {PyErr_SetString(PyExc_ValueError,"invalid bounded reader parameters");return NULL;}
    const char *format_symbol=NULL;
    if(!strcmp(format,"7z")) format_symbol="archive_read_support_format_7zip";
    else if(!strcmp(format,"rar4")) format_symbol="archive_read_support_format_rar";
    else if(!strcmp(format,"rar5")) format_symbol="archive_read_support_format_rar5";
    else if(!strcmp(format,"zip")) format_symbol="archive_read_support_format_zip";
    else {PyErr_SetString(PyExc_ValueError,"unsupported archive format");return NULL;}
    int multi=volumes!=Py_None;
    int64_t lengths[2]={0,0};
    if(multi){
        if(strcmp(format,"rar4")||!PyTuple_CheckExact(volumes)||PyTuple_Size(volumes)!=2){PyErr_SetString(PyExc_ValueError,"exactly two RAR4 volumes required");return NULL;}
        for(int i=0;i<2;++i){PyObject *v=PyTuple_GetItem(volumes,i);if(!v||!PyLong_CheckExact(v)){PyErr_SetString(PyExc_ValueError,"invalid volume length");return NULL;}long long n=PyLong_AsLongLong(v);if(PyErr_Occurred())return NULL;if(n<=0||n>MAX_SOURCE){PyErr_SetString(PyExc_ValueError,"invalid volume length");return NULL;}lengths[i]=n;}
        if(lengths[0]+lengths[1]!=length){PyErr_SetString(PyExc_ValueError,"volume total mismatch");return NULL;}
    }
    Library dll=load_library(path); if(!dll) return NULL;
    Api api={0}; Source source={0}, parts[2]={{0},{0}}; source.aggregate=&source;source.reader=reader;source.length=length;source.input_limit=in_limit;
    if(multi){for(int i=0;i<2;++i){parts[i].aggregate=&source;parts[i].reader=reader;parts[i].length=lengths[i];parts[i].volume=i;parts[i].multivolume=1;}}
    struct archive *a=NULL; int64_t expanded=0; int count=0;
#define BIND(field,symbol) do {Symbol p=lookup(dll,symbol);if(!p||sizeof(p)!=sizeof(api.field)){PyErr_SetString(PyExc_RuntimeError,"missing archive API: " symbol);goto done;}memcpy(&api.field,&p,sizeof(p));}while(0)
    BIND(make,"archive_read_new");BIND(filter,"archive_read_support_filter_none");
    {Symbol p=lookup(dll,format_symbol);if(!p||sizeof(p)!=sizeof(api.format)){PyErr_SetString(PyExc_RuntimeError,"missing format API");goto done;}memcpy(&api.format,&p,sizeof(p));}
    BIND(setseek,"archive_read_set_seek_callback");BIND(open,"archive_read_open2");BIND(next,"archive_read_next_header");BIND(data,"archive_read_data");BIND(free,"archive_read_free");BIND(version,"archive_version_string");BIND(name,"archive_entry_pathname_utf8");BIND(type,"archive_entry_filetype");BIND(size,"archive_entry_size");BIND(size_set,"archive_entry_size_is_set");BIND(encrypted,"archive_entry_is_encrypted");BIND(hardlink,"archive_entry_hardlink");BIND(symlink,"archive_entry_symlink");
    if(multi){BIND(setread,"archive_read_set_read_callback");BIND(setdata,"archive_read_set_callback_data");BIND(appenddata,"archive_read_append_callback_data");BIND(open1,"archive_read_open1");}
#undef BIND
    const char *version=api.version(); if(!version){PyErr_SetString(PyExc_RuntimeError,"missing version");goto done;}
#ifdef _WIN32
    if(strcmp(version,"libarchive 3.8.11")){PyErr_SetString(PyExc_RuntimeError,"unexpected archive library version");goto done;}
#endif
    members=PyList_New(0);seen=PySet_New(NULL);if(!members||!seen)goto done;
    a=api.make();if(!a){PyErr_NoMemory();goto done;}
    if(api.filter(a)!=ARCHIVE_OK||api.format(a)!=ARCHIVE_OK||api.setseek(a,seek_cb)!=ARCHIVE_OK){fail(&source,"archive setup failed");goto done;}
    if(multi){
        if(api.setread(a,read_cb)!=ARCHIVE_OK||api.setdata(a,&parts[0])!=ARCHIVE_OK||api.appenddata(a,&parts[1])!=ARCHIVE_OK||api.open1(a)!=ARCHIVE_OK||source.failed){fail(&source,"multivolume open failed");goto done;}
    }else if(api.open(a,&source,NULL,read_cb,NULL,NULL)!=ARCHIVE_OK||source.failed){fail(&source,"archive open failed");goto done;}
    for(;;){
        struct archive_entry *entry=NULL; int rc=api.next(a,&entry);
        if(source.failed)goto done;
        if(rc==ARCHIVE_EOF)break;
        if(rc!=ARCHIVE_OK||!entry){fail(&source,"invalid archive header");goto done;}
        if(++count>MAX_MEMBERS||api.type(entry)!=AE_IFREG||!api.size_set(entry)||api.encrypted(entry)!=0||api.hardlink(entry)||api.symlink(entry)){fail(&source,"unsupported member or member count");goto done;}
        int64_t size=api.size(entry);
        if(size<0||size>MAX_MEMBER||size>out_limit-expanded){fail(&source,"member output budget exceeded");goto done;}
        const char *name=api.name(entry);size_t n;
        if(!safe_name(name,&n)){fail(&source,"unsafe or unsupported member name");goto done;}
        char lower[256]; for(size_t i=0;i<n;++i){char c=name[i];lower[i]=(c>='A'&&c<='Z')?(char)(c+32):c;}
        PyObject *key=PyUnicode_DecodeASCII(lower,(Py_ssize_t)n,"strict");if(!key)goto done;
        int duplicate=PySet_Contains(seen,key);if(duplicate<0){Py_DECREF(key);goto done;}
        if(duplicate){Py_DECREF(key);fail(&source,"duplicate member name");goto done;}
        if(PySet_Add(seen,key)<0){Py_DECREF(key);goto done;}Py_DECREF(key);
        PyObject *name_obj=PyUnicode_DecodeASCII(name,(Py_ssize_t)n,"strict");if(!name_obj)goto done;
        if(streaming){
            /* Member names are untrusted metadata, never output paths. */
            if(emit(&source,sink,"begin",name_obj)<0){Py_DECREF(name_obj);goto done;}
            Py_DECREF(name_obj);
            char chunk[OUTPUT_CHUNK];
            int64_t written=0;
            while(written<size){
                size_t ask=(size_t)(size-written);if(ask>OUTPUT_CHUNK)ask=OUTPUT_CHUNK;
                la_ssize_t got=api.data(a,chunk,ask);
                if(source.failed||got<=0||(size_t)got>ask){fail(&source,"member read failed");goto done;}
                PyObject *payload=PyBytes_FromStringAndSize(chunk,(Py_ssize_t)got);if(!payload)goto done;
                int emitted=emit(&source,sink,"data",payload);Py_DECREF(payload);
                if(emitted<0)goto done;
                written+=got;
            }
            char extra;la_ssize_t trailing=api.data(a,&extra,1);
            if(source.failed||trailing!=0){fail(&source,"member length or CRC mismatch");goto done;}
            if(emit(&source,sink,"end",Py_None)<0)goto done;
            expanded+=written;
            continue;
        }
        PyObject *body=PyBytes_FromStringAndSize(NULL,(Py_ssize_t)size);if(!body){Py_DECREF(name_obj);goto done;}
        char *dst=PyBytes_AsString(body);if(!dst){Py_DECREF(body);Py_DECREF(name_obj);goto done;}
        int64_t written=0;
        while(written<size){size_t ask=(size_t)(size-written);if(ask>CHUNK)ask=CHUNK;la_ssize_t got=api.data(a,dst+written,ask);if(source.failed||got<=0||(size_t)got>ask){Py_DECREF(body);Py_DECREF(name_obj);fail(&source,"member read failed");goto done;}written+=got;}
        char extra;la_ssize_t trailing=api.data(a,&extra,1);
        if(source.failed||trailing!=0){Py_DECREF(body);Py_DECREF(name_obj);fail(&source,"member length or CRC mismatch");goto done;}
        expanded+=written;
        PyObject *pair=PyTuple_Pack(2,name_obj,body);Py_DECREF(name_obj);Py_DECREF(body);if(!pair)goto done;
        int append=PyList_Append(members,pair);Py_DECREF(pair);if(append<0)goto done;
    }
    if(!count){fail(&source,"empty archive unsupported in probe");goto done;}
    if(multi&&(!parts[0].volume_reads||!parts[1].volume_reads)){fail(&source,"declared volume not read");goto done;}
    if(streaming)
        result=Py_BuildValue("{s:i,s:L,s:L,s:i,s:i,s:s}","memberCount",count,"expandedBytes",(long long)expanded,"sourceBytes",(long long)source.input,"reads",source.reads,"seeks",source.seeks,"library",version);
    else
        result=Py_BuildValue("{s:O,s:L,s:L,s:i,s:i,s:s}","members",members,"expandedBytes",(long long)expanded,"sourceBytes",(long long)source.input,"reads",source.reads,"seeks",source.seeks,"library",version);
done:
    if(a){int rc=api.free(a);if(result&&(rc!=ARCHIVE_OK||source.failed||PyErr_Occurred())){Py_CLEAR(result);fail(&source,"archive close failed");}}
    Py_XDECREF(source.held);Py_XDECREF(parts[0].held);Py_XDECREF(parts[1].held);Py_XDECREF(seen);Py_XDECREF(members);unload(dll);
    if(!result&&!PyErr_Occurred())PyErr_SetString(PyExc_RuntimeError,"archive probe failed");
    return result;
}
static PyObject *read_archive(PyObject *self, PyObject *args){(void)self;return read_archive_impl(args,0);}
static PyObject *stream_archive(PyObject *self, PyObject *args){(void)self;return read_archive_impl(args,1);}
static PyMethodDef methods[]={
    {"read_archive",read_archive,METH_VARARGS,"Read bounded archive members through a caller-provided exact-range callback."},
    {"stream_archive",stream_archive,METH_VARARGS,"Stream bounded member chunks to a synchronous begin/data/end sink; abort on any error."},
    {NULL,NULL,0,NULL}};
static struct PyModuleDef module={PyModuleDef_HEAD_INIT,"_archive_reader_probe",NULL,-1,methods,NULL,NULL,NULL,NULL};
PyMODINIT_FUNC PyInit__archive_reader_probe(void){return PyModule_Create(&module);}
