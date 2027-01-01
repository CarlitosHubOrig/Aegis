/* Linux-only test harness for the linked PE's machine code. Win32 imports
 * are mocked, not sent to Windows or actually executed. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>
#include <sys/mman.h>
#define MS __attribute__((ms_abi))
typedef uint16_t W;
static const char *mode;
static const W *expected_app,*expected_python;
static int launched=0, messages=0, dialogs=0;
static int eq(const W *a,const W *b) {while (*a==*b && *a) {a++;b++;}return *a==*b;}
static unsigned copy(W *dst,const W *src) {unsigned n=0;while ((dst[n]=src[n])) n++;return n;}
static void cat(W *dst,const W *src){while(*dst)dst++;copy(dst,src);}
static int mode_is(const char *s){return !strcmp(mode,s);}
static uint32_t MS env(const W *name,W *out,uint32_t n) {
    assert(n==4096);
    if(eq(name,(const W*)L"LOCALAPPDATA"))return copy(out,(const W*)L"C:\\Users\\A Person\\AppData\\Local");
    assert(eq(name,(const W*)L"USERPROFILE"));
    return copy(out,(const W*)L"C:\\Users\\A Person");
}
static uint32_t MS module(void *h,W *out,uint32_t n){
    assert(!h&&n==4096);
    return copy(out,mode_is("adjacent")?(const W*)L"D:\\Portable Aegis\\Aegis.exe":
                                       (const W*)L"C:\\Users\\A Person\\Downloads\\Aegis.exe");
}
static int MS docs(void *h,int folder,void *token,uint32_t flags,W *out){
    assert(!h&&folder==5&&!token&&!flags);
    copy(out,(const W*)L"C:\\Users\\A Person\\OneDrive\\Documents");
    return 0;
}
static uint32_t MS attr(const W *name) {
    if(mode_is("invalid")||mode_is("cancel"))return 0xffffffffU;
    W path[4096];
    const W *suffixes[]={(const W*)L"\\main.py",(const W*)L"\\core\\version.py",(const W*)L"\\ui\\aegis_window.py"};
    for(int i=0;i<3;i++){copy(path,expected_app);cat(path,suffixes[i]);if(eq(name,path))return 0x80;}
    return eq(name,expected_python)?0x80U:0xffffffffU;
}
static int MS picker(void *dialog){
    dialogs++;assert(*(uint32_t*)dialog==152);
    assert(*(uint32_t*)((char*)dialog+56)==4096);
    if(mode_is("cancel"))return 0;
    W *file=*(W**)((char*)dialog+48);
    assert(mode_is("picked")||mode_is("invalid"));
    copy(file,(const W*)L"D:\\Projects\\Aegis Beta\\main.py");
    return 1;
}
static uint32_t MS dialog_error(void){return 0;}
static int MS create(const W *exe,W *cmd,void *p,void *t,int inherit,uint32_t flags,void *envp,const W *cwd,void *si,void *pi) {
    W command[8192];
    copy(command,(const W*)L"\"");cat(command,expected_python);cat(command,(const W*)L"\" \"");cat(command,expected_app);cat(command,(const W*)L"\\main.py\"");
    assert(eq(exe,expected_python));assert(eq(cmd,command));assert(eq(cwd,expected_app));
    assert(!p&&!t&&!inherit&&!envp&&flags==0x08000000U);
    assert(*(uint32_t *)si==104);
    assert(*(uint32_t *)((char*)si+60)==0);
    launched++;
    if (mode_is("fail")) return 0;
    ((uintptr_t*)pi)[0]=77; ((uintptr_t*)pi)[1]=88;
    return 1;
}
static int MS closehandle(void *h) {assert(h==(void*)77||h==(void*)88);return 1;}
static uint32_t MS waitfn(void *h,uint32_t timeout) {assert(h==(void*)77&&timeout==0xffffffffU);return 0;}
static int MS exitcode(void *h,uint32_t *out) {assert(h==(void*)77);*out=!strcmp(mode,"crash")?6:0;return 1;}
static uint32_t MS last(void) {return 5;}
static int MS msg(void *hwnd,const W *msg,const W *title,uint32_t flags) {
    (void)hwnd;assert(eq(title,(const W *)L"Aegis - CarlitosOrig"));assert(flags==0x10);
    for (;*msg;msg++) putchar((char)*msg);putchar('\n');messages++;return 1;
}
static void MS end(uint32_t status) {
    int error=mode_is("invalid")||mode_is("fail")||mode_is("crash");
    assert(status==(error?1:0));assert(messages==(error?1:0));
    assert(launched==(!mode_is("invalid")&&!mode_is("cancel")));
    assert(dialogs==(mode_is("picked")||mode_is("invalid")||mode_is("cancel")));
    printf("PE test %s: passed\n",mode);exit(0);
}
static void *symbol(const char *name) {
    if(!strcmp(name,"GetEnvironmentVariableW"))return env;
    if(!strcmp(name,"GetModuleFileNameW"))return module;
    if(!strcmp(name,"SHGetFolderPathW"))return docs;
    if(!strcmp(name,"GetOpenFileNameW"))return picker;
    if(!strcmp(name,"CommDlgExtendedError"))return dialog_error;
    if(!strcmp(name,"GetFileAttributesW"))return attr;
    if(!strcmp(name,"CreateProcessW"))return create;
    if(!strcmp(name,"CloseHandle"))return closehandle;
    if(!strcmp(name,"WaitForSingleObject"))return waitfn;
    if(!strcmp(name,"GetExitCodeProcess"))return exitcode;
    if(!strcmp(name,"GetLastError"))return last;
    if(!strcmp(name,"MessageBoxW"))return msg;
    if(!strcmp(name,"ExitProcess"))return end;
    fprintf(stderr,"Unexpected import %s\n",name);abort();
}
static uint16_t u16(void *p){uint16_t a;memcpy(&a,p,2);return a;}
static uint32_t u32(void *p){uint32_t a;memcpy(&a,p,4);return a;}
static uint64_t u64(void *p){uint64_t a;memcpy(&a,p,8);return a;}
static void put64(void *p,uint64_t a){memcpy(p,&a,8);}
int main(int argc,char **argv) {
    assert(argc==3);mode=argv[2];
    if(mode_is("project")){
        expected_app=(const W*)L"C:\\Users\\A Person\\OneDrive\\Documents\\Atlas Shield";
        expected_python=(const W*)L"C:\\Users\\A Person\\OneDrive\\Documents\\Atlas Shield\\.venv\\Scripts\\python.exe";
    }else if(mode_is("adjacent")){
        expected_app=(const W*)L"D:\\Portable Aegis";
        expected_python=(const W*)L"D:\\Portable Aegis\\venv\\Scripts\\python.exe";
    }else if(mode_is("picked")||mode_is("invalid")){
        expected_app=(const W*)L"D:\\Projects\\Aegis Beta";
        expected_python=(const W*)L"D:\\Projects\\Aegis Beta\\.venv\\Scripts\\python.exe";
    }else{
        expected_app=(const W*)L"C:\\Users\\A Person\\AppData\\Local\\Programs\\Aegis\\app";
        expected_python=(const W*)L"C:\\Users\\A Person\\AppData\\Local\\Programs\\Aegis\\.venv\\Scripts\\python.exe";
    }
    FILE *f=fopen(argv[1],"rb");assert(f);fseek(f,0,SEEK_END);long size=ftell(f);rewind(f);
    unsigned char *bin=malloc(size);assert(fread(bin,1,size,f)==(size_t)size);fclose(f);
    unsigned char *pe=bin+u32(bin+60);assert(!memcmp(pe,"PE\0\0",4));
    assert(u16(pe+4)==0x8664);unsigned nsec=u16(pe+6);unsigned char *opt=pe+24;
    assert(u16(opt)==0x20b&&u16(opt+68)==2);uint32_t sz=u32(opt+56);
    unsigned char *base=mmap(NULL,sz,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(base!=MAP_FAILED);
    memcpy(base,bin,u32(opt+60));
    unsigned char *sh=opt+u16(pe+20);
    for(unsigned i=0;i<nsec;i++,sh+=40){
        uint32_t rva=u32(sh+12),raw=u32(sh+16),off=u32(sh+20);
        assert(rva+raw<=sz&&off+raw<=(uint32_t)size);
        if(raw)memcpy(base+rva,bin+off,raw);
    }
    uint64_t delta=(uintptr_t)base-u64(opt+24);
    uint32_t relrva=u32(opt+112+5*8), relsz=u32(opt+116+5*8);
    for(uint32_t off=0;off<relsz;){
        unsigned char *block=base+relrva+off;uint32_t page=u32(block),blen=u32(block+4);
        assert(blen>=8&&off+blen<=relsz);
        for(uint32_t j=8;j<blen;j+=2){
            uint16_t item=u16(block+j);if(!item)continue;assert((item>>12)==10);
            unsigned char *at=base+page+(item&0xfff);put64(at,u64(at)+delta);
        }off+=blen;
    }
    unsigned char *desc=base+u32(opt+112+8);
    while(u32(desc+12)){
        unsigned char *lookup=base+u32(desc),*iat=base+u32(desc+16);
        for(unsigned j=0;u64(lookup+j*8);j++){
            const char *name=(char*)(base+u64(lookup+j*8)+2);
            put64(iat+j*8,(uintptr_t)symbol(name));
        }desc+=20;
    }
    void (MS *entry)(void)=(void*)(base+u32(opt+16));entry();abort();
}
