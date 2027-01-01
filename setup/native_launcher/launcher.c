/*
 * Aegis GUI launcher - CarlitosOrig.
 * Freestanding Windows x64 executable: only Win32 API imports.
 * It launches the existing per-user installation; no writes or network.
 */
typedef unsigned short W;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef int BOOL;
typedef void *HANDLE;

typedef struct {
    U32 cb;
    W *reserved, *desktop, *title;
    U32 x,y,xsize,ysize,xchars,ychars,fill,flags;
    unsigned short show, reserved2;
    unsigned char *reserved_ptr;
    HANDLE stdin_handle, stdout_handle, stderr_handle;
} STARTUPINFO;
typedef struct {
    HANDLE process, thread;
    U32 pid, tid;
} PROCESSINFO;
typedef struct {
    U32 size;
    HANDLE owner, instance;
    const W *filter;
    W *custom_filter;
    U32 max_custom, filter_index;
    W *file;
    U32 max_file;
    W *file_title;
    U32 max_title;
    const W *initial_dir, *title;
    U32 flags;
    unsigned short file_offset, extension_offset;
    const W *default_extension;
    U64 custom_data;
    void *hook;
    const W *template_name;
    void *reserved;
    U32 reserved2, flags_ex;
} OPENFILENAME;
_Static_assert(sizeof(OPENFILENAME)==152, "OPENFILENAMEW x64 ABI");
_Static_assert(sizeof(STARTUPINFO)==104, "STARTUPINFOW x64 ABI");
_Static_assert(sizeof(PROCESSINFO)==24, "PROCESS_INFORMATION x64 ABI");

extern U32 (*__imp_GetModuleFileNameW)(HANDLE,W *,U32);
extern int (*__imp_SHGetFolderPathW)(HANDLE,int,HANDLE,U32,W *);
extern BOOL (*__imp_GetOpenFileNameW)(OPENFILENAME *);
extern U32 (*__imp_CommDlgExtendedError)(void);
extern U32 (*__imp_GetEnvironmentVariableW)(const W *, W *, U32);
extern U32 (*__imp_GetFileAttributesW)(const W *);
extern BOOL (*__imp_CreateProcessW)(const W *, W *, void *, void *, BOOL, U32, void *, const W *, STARTUPINFO *, PROCESSINFO *);
extern BOOL (*__imp_CloseHandle)(HANDLE);
extern U32 (*__imp_WaitForSingleObject)(HANDLE,U32);
extern BOOL (*__imp_GetExitCodeProcess)(HANDLE,U32 *);
extern U32 (*__imp_GetLastError)(void);
extern void (*__imp_ExitProcess)(U32);
extern int (*__imp_MessageBoxW)(HANDLE, const W *, const W *, U32);

/* Static storage is zero-initialized. Avoid CRT dependencies or large stack allocations. */
static W root[4096], app[4096], python[4096], script[4096], command[8192], message[256];
static W probe[4096], candidate[4096], parent[4096], documents[4096], picked[4096];
static OPENFILENAME dialog;
static STARTUPINFO start;
static PROCESSINFO process;
static const W title[] = L"Aegis - CarlitosOrig";

static int append(W *dst, U32 cap, const W *src) {
    U32 pos = 0;
    while (pos < cap && dst[pos]) ++pos;
    if (pos == cap) return 0;
    while (*src) {
        if (pos + 1 >= cap) return 0;
        dst[pos++] = *src++;
    }
    dst[pos] = 0;
    return 1;
}
static int exists(const W *path) {
    U32 attr = __imp_GetFileAttributesW(path);
    return attr != 0xffffffffU && !(attr & 0x10U);
}
static void __attribute__((noreturn)) report(const W *text) {
    __imp_MessageBoxW((HANDLE)0, text, title, 0x10U);
    __imp_ExitProcess(1);
    __builtin_unreachable();
}
static void __attribute__((noreturn)) error_code(U32 code) {
    W rev[16]; U32 k=0;
    append(message, 256, L"No se pudo iniciar Aegis. Codigo de Windows: ");
    do { rev[k++]=(W)(L'0'+code%10U); code/=10U; } while (code && k<16);
    W digit[2]; digit[1]=0;
    while(k) { digit[0]=rev[--k]; append(message, 256, digit); }
    report(message);
    __builtin_unreachable();
}
static int join(W *dest, const W *base, const W *tail) {
    dest[0]=0;
    return append(dest,4096,base) && append(dest,4096,tail);
}
static int dirname(W *path) {
    U32 i=0,last=0;
    while (i<4096 && path[i]) {
        if (path[i]==L'\\' || path[i]==L'/') last=i;
        ++i;
    }
    if (!last || i==4096) return 0;
    path[last]=0;
    return 1;
}
static int eq(const W *a,const W *b) {
    while (*a && *a==*b) {++a;++b;}
    return *a==*b;
}
static int is_app_subfolder(const W *path) {
    const W *last=path;
    for(const W *p=path;*p;p++) if(*p==L'\\'||*p==L'/') last=p+1;
    return eq(last,L"app");
}
static int try_python(const W *directory) {
    const W *suffixes[]={
        L"\\.venv\\Scripts\\python.exe",
        L"\\venv\\Scripts\\python.exe",
        L"\\.venv\\Scripts\\pythonw.exe",
        L"\\venv\\Scripts\\pythonw.exe"
    };
    for (U32 i=0;i<4;i++) if (join(python,directory,suffixes[i]) && exists(python)) return 1;
    return 0;
}
static int try_app(const W *directory) {
    // Reject generic main.py files; the expected Aegis Beta source layout must exist.
    if (!join(script,directory,L"\\main.py") || !exists(script) ||
        !join(probe,directory,L"\\core\\version.py") || !exists(probe) ||
        !join(probe,directory,L"\\ui\\aegis_window.py") || !exists(probe)) return 0;
    if (!try_python(directory)) {
        if (!is_app_subfolder(directory) || !join(parent,directory,L"") ||
            !dirname(parent) || !try_python(parent)) return 0;
    }
    return join(app,directory,L"");
}
static int try_root(const W *directory) {
    if (try_app(directory)) return 1;
    return join(candidate,directory,L"\\app") && try_app(candidate);
}
static int locate(void) {
    U32 n=__imp_GetModuleFileNameW(0,root,4096);
    if (n && n<4096 && dirname(root) && try_root(root)) return 1;
    n=__imp_GetEnvironmentVariableW(L"LOCALAPPDATA",root,4096);
    if (n && n<4096 && append(root,4096,L"\\Programs\\Aegis") && try_root(root)) return 1;
    if (__imp_SHGetFolderPathW(0,5,0,0,documents)==0 && documents[0]) {
        if (join(root,documents,L"\\Atlas Shield") && try_root(root)) return 1;
        if (join(root,documents,L"\\Aegis") && try_root(root)) return 1;
    }
    n=__imp_GetEnvironmentVariableW(L"USERPROFILE",root,4096);
    if (n && n<4096 && append(root,4096,L"\\Documents\\Atlas Shield") && try_root(root)) return 1;
    return 0;
}
static int choose(void) {
    dialog.size=sizeof(dialog);
    dialog.filter=L"Archivo principal de Aegis (main.py)\0main.py\0\0";
    dialog.filter_index=1;
    dialog.file=picked;
    dialog.max_file=4096;
    dialog.initial_dir=documents[0]?documents:0;
    dialog.title=L"Selecciona el archivo main.py de tu Aegis Beta";
    dialog.flags=0x00080000U|0x00001000U|0x00000800U|0x00000008U;
    if (!__imp_GetOpenFileNameW(&dialog)) {
        U32 code=__imp_CommDlgExtendedError();
        if (code) error_code(code);
        return 0;
    }
    if (!dirname(picked) || !try_app(picked))
        report(L"Esa carpeta no contiene Aegis Beta y su entorno Python (.venv o venv). Selecciona el main.py del proyecto correcto.");
    return 1;
}
void entry(void) {
    if (!locate() && !choose()) {
        __imp_ExitProcess(0);
        __builtin_unreachable();
    }
    if (!append(command,8192,L"\"") || !append(command,8192,python) ||
        !append(command,8192,L"\" \"") || !append(command,8192,script) ||
        !append(command,8192,L"\""))
        report(L"No se pudo preparar la ruta de inicio.");
    start.cb=sizeof(start);
    /* CREATE_NO_WINDOW suppresses only the console subsystem. No SW_HIDE flag
       is set: Qt must be allowed to show its main window normally. */
    if (!__imp_CreateProcessW(python,command,0,0,0,0x08000000U,0,app,&start,&process))
        error_code(__imp_GetLastError());
    __imp_CloseHandle(process.thread);
    U32 code=0;
    if (__imp_WaitForSingleObject(process.process,0xffffffffU)==0 &&
        !__imp_GetExitCodeProcess(process.process,&code)) code=0;
    __imp_CloseHandle(process.process);
    if (code) error_code(code);
    __imp_ExitProcess(0);
    __builtin_unreachable();
}
