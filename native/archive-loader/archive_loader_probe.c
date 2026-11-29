/* Generic read-only native library version probe. No evidence parsing. */
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x030D0000
#define WIN32_LEAN_AND_MEAN
#include <Python.h>
#include <windows.h>
#include <wchar.h>

typedef const char * (__cdecl *version_fn)(void);
static PyObject *probe_version(PyObject *self, PyObject *arg) {
    (void)self;
    Py_ssize_t n = 0;
    wchar_t *path = PyUnicode_AsWideCharString(arg, &n);
    if (!path) return NULL;
    /* Require a fully qualified drive path, not UNC, device or relative paths. */
    if (n < 4 || !((path[0]>=L'A' && path[0]<=L'Z') || (path[0]>=L'a' && path[0]<=L'z')) || path[1]!=L':' || path[2]!=L'\\' || wcslen(path)!=(size_t)n) {
        PyMem_Free(path);
        PyErr_SetString(PyExc_ValueError, "Absolute local DLL path required");
        return NULL;
    }
    HMODULE dll = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    DWORD err = dll ? 0 : GetLastError();
    PyMem_Free(path);
    if (!dll) return PyErr_SetFromWindowsErr((int)err);
    FARPROC proc = GetProcAddress(dll, "archive_version_string");
    if (!proc) {
        err=GetLastError(); FreeLibrary(dll); return PyErr_SetFromWindowsErr((int)err);
    }
    const char *version = ((version_fn)proc)();
    PyObject *result = NULL;
    if (!version) PyErr_SetString(PyExc_RuntimeError, "Null archive version");
    else {
        size_t len=0;
        while (len<128 && version[len]!='\0') ++len;
        if (len==128) PyErr_SetString(PyExc_RuntimeError, "Unexpected archive version length");
        else result=PyUnicode_DecodeASCII(version,(Py_ssize_t)len,"strict");
    }
    FreeLibrary(dll);
    return result;
}
static PyMethodDef methods[] = {
    {"probe_version", probe_version, METH_O, "Return archive_version_string from a caller-authorized local DLL."},
    {NULL,NULL,0,NULL}
};
static struct PyModuleDef module = {PyModuleDef_HEAD_INIT,"_archive_loader_probe",NULL,-1,methods,NULL,NULL,NULL,NULL};
PyMODINIT_FUNC PyInit__archive_loader_probe(void) {return PyModule_Create(&module);}
