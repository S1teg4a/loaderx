// app.m — entry point + AppDelegate. LXVC dari loader.m dipasang sebagai root.
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>

@interface LXVC : UIViewController
@end

// crash.txt harus mencatat SEMUA jenis kematian, bukan hanya NSException:
// di iOS 26/27 app paling sering mati karena SIGSEGV/SIGBUS dari API private
// atau dibunuh watchdog. Tanpa ini, "force close" tidak meninggalkan jejak.
static NSString *lx_crash_dir(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *dir = [docs stringByAppendingPathComponent:@"LoaderX"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                             withIntermediateDirectories:YES attributes:nil error:NULL];
    return dir;
}

static void lx_write_crash(NSString *txt) {
    @try {
        [txt writeToFile:[lx_crash_dir() stringByAppendingPathComponent:@"crash.txt"]
              atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    } @catch (NSException *ignored) {}
}

static void lx_crash_handler(NSException *e) {
    @try {
        NSString *txt = [NSString stringWithFormat:
            @"exception: %@\nreason: %@\ncallStack:\n%@\n",
            e.name, e.reason,
            [e.callStackSymbols componentsJoinedByString:@"\n"]];
        lx_write_crash(txt);
    } @catch (NSException *ignored) {}
}

static void lx_signal_handler(int sig, siginfo_t *info, void *ctx) {
    // hanya syscall = aman di dalam signal handler
    char path[512];
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    snprintf(path, sizeof(path), "%s/LoaderX/crash.txt", docs.UTF8String);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        char head[256];
        int n = snprintf(head, sizeof(head), "signal: %d\naddress: %p\n", sig,
                         info ? info->si_addr : NULL);
        if (n > 0) write(fd, head, (size_t)n);
        close(fd);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void lx_install_crash_handler(void) {
    NSSetUncaughtExceptionHandler(&lx_crash_handler);

    // altstack dialokasikan di heap: array statis sebesar SIGSTKSZ*4 membengkakkan
    // __bss ratusan KB tanpa manfaat.
    static void *altstack = NULL;
    if (!altstack) altstack = calloc(1, SIGSTKSZ * 2);
    if (altstack) {
        stack_t ss;
        ss.ss_sp = altstack;
        ss.ss_size = SIGSTKSZ * 2;
        ss.ss_flags = 0;
        sigaltstack(&ss, NULL);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = lx_signal_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    int sigs[] = { SIGSEGV, SIGBUS, SIGABRT, SIGFPE };
    for (unsigned i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) sigaction(sigs[i], &sa, NULL);
}

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    lx_install_crash_handler();
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    UIViewController *root = nil;
    @try {
        root = [[LXVC alloc] init];
    } @catch (NSException *e) {
        NSLog(@"[app] LXVC init gagal: %@", e.reason);
        lx_write_crash([NSString stringWithFormat:@"LXVC init: %@ %@", e.name, e.reason]);
    }
    if (!root) {
        UIViewController *fb = [UIViewController new];
        fb.view.backgroundColor = [UIColor blackColor];
        UILabel *l = [[UILabel alloc] initWithFrame:fb.view.bounds];
        l.text = @"LoaderX gagal start";
        l.textColor = [UIColor whiteColor];
        l.textAlignment = NSTextAlignmentCenter;
        l.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        [fb.view addSubview:l];
        root = fb;
    }
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:root];
    nav.navigationBar.barStyle = UIBarStyleBlack;
    self.window.rootViewController = nav;
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, @"AppDelegate");
    }
}
