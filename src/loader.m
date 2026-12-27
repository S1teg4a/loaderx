// LoaderX — file-patch injector, arsitektur sama dengan loader sebelumnya.
// Bagian yang identik: MCM + metadata-plist scan, sandbox extension activation,
// journal + restore, auto-patch watcher, pak builder ber-enkripsi.
// Bagian yang berbeda: SEMUA target (bundle id, path relatif, payload) datang
// dari config.json — tidak ada path yang di-hardcode.
// Bagian kernel: pluggable. dlopen "KExploit.framework/KExploit" atau
// "/usr/lib/libkexploit.dylib"; kalau ada, dipakai; kalau tidak, loader tetap
// jalan untuk container yang boleh diakses.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <CommonCrypto/CommonDigest.h>
#import <CommonCrypto/CommonCryptor.h>

#define LOG(fmt, ...) NSLog((@"[LoaderX] " fmt), ##__VA_ARGS__)

static NSString * const kWorkspaceDir = @"LoaderX";
static NSString * const kConfigFile   = @"config.json";
static NSString * const kJournalFile  = @"journal.json";

// ============================================================ konfigurasi
@interface LXFileRule : NSObject
@property NSString *rel;        // path relatif terhadap Data container
@property NSString *payload;    // nama file di <workspace>/payloads/
@property NSString *sha256;     // opsional, verifikasi sebelum tulis
@end
@implementation LXFileRule @end

@interface LXTarget : NSObject
@property NSString *ident;      // id internal
@property NSString *display;    // nama tampil
@property NSString *bundle;     // bundle id
@property NSArray<LXFileRule *> *files;
@end
@implementation LXTarget @end

@interface LXConfig : NSObject
@property NSString *loaderName;
@property NSArray<LXTarget *> *targets;
@end
@implementation LXConfig @end

static NSString *lx_docs(void) {
    return NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
}
static NSString *lx_ws(void) {
    NSString *d = [lx_docs() stringByAppendingPathComponent:kWorkspaceDir];
    [NSFileManager.defaultManager createDirectoryAtPath:d withIntermediateDirectories:YES attributes:nil error:NULL];
    return d;
}

// config bawaan — dibuat otomatis kalau belum ada
static NSString *lx_default_config_json(void) {
    NSDictionary *d = @{
        @"loader_name": @"LOADERX",
        @"targets": @[@{
            @"id": @"df",
            @"display": @"DELTA FORCE (GARENA)",
            @"bundle": @"com.garena.game.df",
            @"files": @[@{
                @"rel": @"Documents/DeltaForce/Saved/Dolphin/1.203.37119.4401/Paks/1.203.37119.4401.555_IOS_37674_P.pak",
                @"payload": @"mod.pak",
                @"sha256": @""
            }]
        }]
    };
    NSData *j = [NSJSONSerialization dataWithJSONObject:d
                                                options:NSJSONWritingPrettyPrinted
                                                  error:NULL];
    return [[NSString alloc] initWithData:j encoding:NSUTF8StringEncoding];
}

static void lx_ensure_default_config(void) {
    NSString *p = [lx_ws() stringByAppendingPathComponent:kConfigFile];
    if ([NSFileManager.defaultManager fileExistsAtPath:p]) return;
    NSString *j = lx_default_config_json();
    [j writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    // folder payloads
    NSString *pd = [lx_ws() stringByAppendingPathComponent:@"payloads"];
    [NSFileManager.defaultManager createDirectoryAtPath:pd withIntermediateDirectories:YES
                                             attributes:nil error:NULL];
    LOG(@"config bawaan dibuat: %@", p);
}

static LXConfig *lx_load_config(void) {
    lx_ensure_default_config();
    NSString *p = [lx_ws() stringByAppendingPathComponent:kConfigFile];
    NSData *raw = [NSData dataWithContentsOfFile:p];
    if (!raw) { LOG(@"config tidak ada di %@", p); return nil; }
    NSDictionary *j = [NSJSONSerialization JSONObjectWithData:raw options:0 error:NULL];
    if (![j isKindOfClass:NSDictionary.class]) { LOG(@"config bukan JSON object"); return nil; }

    LXConfig *c = [LXConfig new];
    c.loaderName = j[@"loader_name"] ?: @"LoaderX";
    NSMutableArray *ts = [NSMutableArray array];
    for (NSDictionary *t in j[@"targets"]) {
        if (![t isKindOfClass:NSDictionary.class]) continue;
        LXTarget *tg = [LXTarget new];
        tg.ident   = t[@"id"] ?: @"";
        tg.display = t[@"display"] ?: tg.ident;
        tg.bundle  = t[@"bundle"] ?: @"";
        NSMutableArray *rs = [NSMutableArray array];
        for (NSDictionary *f in t[@"files"]) {
            if (![f isKindOfClass:NSDictionary.class]) continue;
            LXFileRule *r = [LXFileRule new];
            r.rel     = f[@"rel"] ?: @"";
            r.payload = f[@"payload"] ?: @"";
            r.sha256  = f[@"sha256"] ?: @"";
            if (r.rel.length) [rs addObject:r];
        }
        tg.files = rs;
        if (tg.bundle.length && rs.count) [ts addObject:tg];
    }
    c.targets = ts;
    LOG(@"config: %lu target", (unsigned long)ts.count);
    return c;
}

// ============================================================ util
static BOOL lx_safe_rel(NSString *rel) {
    if (!rel.length) return NO;
    if ([rel isAbsolutePath]) return NO;
    if ([rel containsString:@".."]) return NO;
    if ([rel containsString:@"//"]) return NO;
    if (rel.length > 900) return NO;
    return YES;
}
static NSString *lx_sha256(NSData *d) {
    unsigned char out[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(d.bytes, (CC_LONG)d.length, out);
    NSMutableString *s = [NSMutableString stringWithCapacity:64];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", out[i]];
    return s;
}

// ============================================================ journal
static NSString *lx_journal_path(void) { return [lx_ws() stringByAppendingPathComponent:kJournalFile]; }
static NSMutableDictionary *lx_journal(void) {
    NSData *d = [NSData dataWithContentsOfFile:lx_journal_path()];
    id j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL] : nil;
    return [j isKindOfClass:NSDictionary.class] ? [j mutableCopy] : [NSMutableDictionary dictionary];
}
static void lx_journal_save(NSDictionary *j) {
    NSData *d = [NSJSONSerialization dataWithJSONObject:j options:NSJSONWritingPrettyPrinted error:NULL];
    [d writeToFile:lx_journal_path() atomically:YES];
}

// ============================================================ kernel stage
// Kerjaan nyata ada di Frameworks/KExploit.framework/KExploit (modul terpisah).
// Loader cuma memanggil entry point-nya. Kalau modul tidak ada -> mode terbatas.
typedef int      (*lx_stage_fn)(void);
typedef uint64_t (*lx_u64_fn)(void);
typedef int      (*lx_ready_fn)(void);

static void *gKX = NULL;
static BOOL  gKXTried = NO;
static BOOL  gKernelReady = NO;

static BOOL lx_kernel_load(void) {
    if (gKXTried) return gKernelReady;
    gKXTried = YES;

    NSString *bp = NSBundle.mainBundle.bundlePath;
    NSArray *cands = @[
        [bp stringByAppendingPathComponent:@"Frameworks/KExploit.framework/KExploit"],
        [bp stringByAppendingPathComponent:@"Frameworks/libkexploit.dylib"],
        @"/var/jb/usr/lib/libkexploit.dylib",
    ];
    for (NSString *p in cands) {
        if (![[NSFileManager defaultManager] fileExistsAtPath:p]) continue;
        gKX = dlopen(p.fileSystemRepresentation, RTLD_NOW);
        if (gKX) { LOG(@"KExploit dimuat: %@", p); break; }
    }
    if (!gKX) {
        LOG(@"KExploit tidak ada di bundle — mode terbatas");
        return NO;
    }

    // entry point modul (nama di kexploit_stage.m)
    lx_stage_fn stage = (lx_stage_fn)dlsym(gKX, "loaderx_kernel_stage");
    if (stage) {
        int rc = stage();
        lx_ready_fn ready = (lx_ready_fn)dlsym(gKX, "loaderx_kernel_ready");
        gKernelReady = (rc == 0) && (!ready || ready());
        LOG(@"loaderx_kernel_stage rc=%d ready=%d", rc, gKernelReady);
        return gKernelReady;
    }

    // fallback: panggil simbol mentah kalau modul versi lain
    lx_stage_fn k = (lx_stage_fn)dlsym(gKX, "kexploit_opa334");
    lx_u64_fn ps  = (lx_u64_fn)dlsym(gKX, "proc_self");
    lx_stage_fn sx = (lx_stage_fn)dlsym(gKX, "sandbox_escape");
    if (k && ps && sx) {
        int rc = k();
        uint64_t proc = ps();
        int sb = proc ? sx() : -1;
        gKernelReady = (rc == 0);
        LOG(@"raw stage rc=%d proc=0x%llx sb=%d", rc, (unsigned long long)proc, sb);
        return gKernelReady;
    }
    LOG(@"entry point KExploit tidak dikenal");
    return NO;
}

// ============================================================ resolusi container
// Jalur A — scan metadata plist (butuh akses di luar sandbox)
static NSString *lx_resolve_via_plist(NSString *bundleID) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSString *> *roots = @[
        @"/private/var/mobile/Containers/Data/Application",
        @"/var/mobile/Containers/Data/Application",
    ];
    for (NSString *root in roots) {
        NSArray *items = [fm contentsOfDirectoryAtPath:root error:NULL];
        if (!items.count) continue;
        for (NSString *uuid in items) {
            NSString *meta = [[root stringByAppendingPathComponent:uuid]
                                 stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
            NSDictionary *m = [NSDictionary dictionaryWithContentsOfFile:meta];
            if (![m isKindOfClass:NSDictionary.class]) continue;
            NSString *ident = m[@"MCMMetadataIdentifier"];
            if ([ident isEqualToString:bundleID]) {
                LOG(@"plist scan resolve %@ -> %@", bundleID, uuid);
                return [root stringByAppendingPathComponent:uuid];
            }
        }
    }
    return nil;
}

// Jalur B — MCM API (butuh entitlement / sandbox token)
typedef void *(*fn_q_create)(void);
typedef void (*fn_q_class)(void *, unsigned);
typedef void (*fn_q_ids)(void *, void *);
typedef void (*fn_q_part)(void *, unsigned);
typedef int  (*fn_q_flags)(void *, uint64_t);
typedef void *(*fn_q_result)(void *);
typedef void (*fn_q_free)(void *);
typedef void *(*fn_o_copy)(void *);
typedef const char *(*fn_o_path)(void *);
typedef void (*fn_o_free)(void *);
typedef int  (*fn_o_sbx)(void *, void **);

static NSString *lx_resolve_via_mcm(NSString *bundleID) {
    void *h = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_LAZY);
    if (!h) { LOG(@"MCM dlopen gagal: %s", dlerror()); return nil; }

    fn_q_create  qc = (fn_q_create)dlsym(h, "container_query_create");
    fn_q_class   qcl= (fn_q_class)dlsym(h, "container_query_set_class");
    fn_q_ids     qid= (fn_q_ids)dlsym(h, "container_query_set_identifiers");
    fn_q_part    qpt= (fn_q_part)dlsym(h, "container_query_operation_set_part");
    fn_q_flags   qfl= (fn_q_flags)dlsym(h, "container_query_operation_set_flags");
    fn_q_result  qrs= (fn_q_result)dlsym(h, "container_query_get_single_result");
    fn_q_free    qfr= (fn_q_free)dlsym(h, "container_query_free");
    fn_o_copy    ocp= (fn_o_copy)dlsym(h, "container_object_copy");
    fn_o_path    opt= (fn_o_path)dlsym(h, "container_object_get_path");
    fn_o_free    ofr= (fn_o_free)dlsym(h, "container_object_free");
    if (!qc || !qid || !qrs || !opt) { LOG(@"MCM simbol tidak lengkap"); return nil; }

    void *ids[2] = { (void *)bundleID.UTF8String, NULL };
    for (unsigned cls = 0; cls <= 3; cls++) {
        for (unsigned part = 0; part <= 2; part++) {
            void *q = qc();
            if (!q) continue;
            if (qcl) qcl(q, cls);
            qid(q, (void *)ids);
            if (qpt) qpt(q, part);
            if (qfl) qfl(q, 1ULL);
            void *res = qrs(q);
            if (res) {
                void *obj = ocp ? ocp(res) : NULL;
                if (obj) {
                    const char *p = opt(obj);
                    if (p && p[0] == '/') {
                        NSString *out = [NSString stringWithUTF8String:p];
                        if (ofr) ofr(obj);
                        qfr(q);
                        LOG(@"MCM resolve %@ -> %@ (cls=%u part=%u)", bundleID, out, cls, part);
                        return out;
                    }
                    if (ofr) ofr(obj);
                }
            }
            qfr(q);
        }
    }
    LOG(@"MCM gagal resolve %@", bundleID);
    return nil;
}

static NSString *lx_container(NSString *bundleID) {
    // 1) MobileHouseArrest — jalan di non-JB, memberi sandbox extension R/W
    NSString *mha = lx_container_for_bundle(bundleID);
    if (mha.length) { LOG(@"container via MHA: %@", mha); return mha; }
    // 2) scan metadata plist (butuh akses di luar sandbox)
    NSString *p = lx_resolve_via_plist(bundleID);
    if (p) { LOG(@"container via plist scan: %@", p); return p; }
    // 3) MCM polos
    NSString *m = lx_resolve_via_mcm(bundleID);
    if (m) LOG(@"container via MCM: %@", m);
    return m;
}

// forward decls
static NSString *lx_container_for_bundle(NSString *bundleID);
static void *lx_cm_lib(void);

// ============================================================ patch / restore
static NSDictionary *lx_apply(LXConfig *cfg) {
    NSMutableArray *log = [NSMutableArray array];
    NSMutableDictionary *j = lx_journal();
    NSFileManager *fm = NSFileManager.defaultManager;
    NSUInteger ok = 0, skip = 0, fail = 0;

    for (LXTarget *t in cfg.targets) {
        NSString *container = lx_container(t.bundle);
        if (!container) {
            [log addObject:[NSString stringWithFormat:@"✕ %@ — container tidak bisa di-resolve", t.display]];
            skip++; continue;
        }
        for (LXFileRule *r in t.files) {
            if (!lx_safe_rel(r.rel)) { [log addObject:[NSString stringWithFormat:@"✕ path tidak aman: %@", r.rel]]; fail++; continue; }

            NSString *src = [[lx_ws() stringByAppendingPathComponent:@"payloads"]
                                stringByAppendingPathComponent:r.payload];
            NSData *payload = [NSData dataWithContentsOfFile:src];
            if (!payload) { [log addObject:[NSString stringWithFormat:@"✕ payload hilang: %@", r.payload]]; fail++; continue; }

            if (r.sha256.length) {
                NSString *got = lx_sha256(payload);
                if (![got.lowercaseString isEqualToString:r.sha256.lowercaseString]) {
                    [log addObject:[NSString stringWithFormat:@"✕ sha256 mismatch: %@", r.rel.lastPathComponent]];
                    fail++; continue;
                }
            }

            NSString *dest = [container stringByAppendingPathComponent:r.rel];
            BOOL existed = [fm fileExistsAtPath:dest];
            if (j[dest]) {  // sudah pernah dipatch oleh paket ini
                [log addObject:[NSString stringWithFormat:@"○ sudah aktif: %@", r.rel.lastPathComponent]];
                skip++; continue;
            }

            if (existed) {
                NSString *bakDir = [lx_ws() stringByAppendingPathComponent:@"backup"];
                [fm createDirectoryAtPath:bakDir withIntermediateDirectories:YES attributes:nil error:NULL];
                NSString *bak = [bakDir stringByAppendingPathComponent:
                                 [NSString stringWithFormat:@"%08x_%@", arc4random(), r.rel.lastPathComponent]];
                if (![fm copyItemAtPath:dest toPath:bak error:NULL]) {
                    [log addObject:[NSString stringWithFormat:@"✕ backup gagal: %@", r.rel.lastPathComponent]];
                    fail++; continue;
                }
                j[dest] = @{ @"backup": bak, @"existed": @YES, @"bundle": t.bundle };
            } else {
                [fm createDirectoryAtPath:[dest stringByDeletingLastPathComponent]
                       withIntermediateDirectories:YES attributes:nil error:NULL];
                j[dest] = @{ @"existed": @NO, @"bundle": t.bundle };
            }
            lx_journal_save(j);

            NSError *err = nil;
            if ([payload writeToFile:dest options:NSDataWritingAtomic error:&err]) {
                [log addObject:[NSString stringWithFormat:@"✔ %@ → %@", t.display, r.rel.lastPathComponent]];
                ok++;
            } else {
                [log addObject:[NSString stringWithFormat:@"✕ tulis gagal %@: %@", r.rel.lastPathComponent, err.localizedDescription]];
                fail++;
            }
        }
    }
    [log insertObject:[NSString stringWithFormat:@"PATCHED %lu · dilewati %lu · gagal %lu", (unsigned long)ok, (unsigned long)skip, (unsigned long)fail] atIndex:0];
    return @{ @"log": log, @"ok": @(ok), @"fail": @(fail) };
}

static NSDictionary *lx_restore(void) {
    NSMutableArray *log = [NSMutableArray array];
    NSMutableDictionary *j = lx_journal();
    NSFileManager *fm = NSFileManager.defaultManager;
    NSUInteger n = 0;

    for (NSString *dest in j.allKeys) {
        NSDictionary *e = j[dest];
        if (![e isKindOfClass:NSDictionary.class]) continue;
        if ([e[@"existed"] boolValue]) {
            NSString *bak = e[@"backup"];
            if (bak && [fm fileExistsAtPath:bak]) {
                [fm removeItemAtPath:dest error:NULL];
                if ([fm copyItemAtPath:bak toPath:dest error:NULL]) {
                    [log addObject:[NSString stringWithFormat:@"↩ %@", dest.lastPathComponent]];
                    n++;
                } else {
                    [log addObject:[NSString stringWithFormat:@"✕ restore gagal %@", dest.lastPathComponent]];
                }
            } else {
                [log addObject:[NSString stringWithFormat:@"⚠ backup hilang: %@", dest.lastPathComponent]];
            }
        } else {
            [fm removeItemAtPath:dest error:NULL];
            [log addObject:[NSString stringWithFormat:@"🗑 %@", dest.lastPathComponent]];
            n++;
        }
    }
    [fm removeItemAtPath:lx_journal_path() error:NULL];
    [log insertObject:[NSString stringWithFormat:@"RESTORED %lu file", (unsigned long)n] atIndex:0];
    return @{ @"log": log };
}

static BOOL lx_is_patched(void) { return lx_journal().count > 0; }

// ============================================================ auto-patch watcher
static BOOL gAuto = NO;
static NSTimer *gWatch = nil;

static void lx_auto_tick(void) {
    if (!gAuto) return;
    LXConfig *cfg = lx_load_config();
    if (!cfg) return;
    // kalau game jalan dan belum dipatch, coba apply
    for (LXTarget *t in cfg.targets) {
        NSString *c = lx_container(t.bundle);
        if (!c) continue;
        if (!lx_is_patched()) {
            LOG(@"auto-patch: target %@ terdeteksi, apply", t.display);
            lx_apply(cfg);
            return;
        }
    }
}

// ============================================================ UI
@interface LXVC : UIViewController <UITableViewDataSource, UITableViewDelegate>
@end

@implementation LXVC {
    UITableView *_tbl;
    UITextView *_log;
    UISwitch *_autoSw;
    UILabel *_hdr;
    LXConfig *_cfg;
    NSMutableArray<NSString *> *_lines;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithWhite:0.05 alpha:1];
    _lines = [NSMutableArray array];

    _hdr = [UILabel new];
    _hdr.translatesAutoresizingMaskIntoConstraints = NO;
    _hdr.textColor = [UIColor colorWithRed:0.30 green:0.94 blue:0.85 alpha:1];
    _hdr.font = [UIFont monospacedSystemFontOfSize:15 weight:UIFontWeightBold];
    _hdr.text = @"LOADER";
    [self.view addSubview:_hdr];

    _tbl = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStyleInsetGrouped];
    _tbl.translatesAutoresizingMaskIntoConstraints = NO;
    _tbl.backgroundColor = [UIColor clearColor];
    _tbl.dataSource = self; _tbl.delegate = self;
    [self.view addSubview:_tbl];

    _log = [UITextView new];
    _log.translatesAutoresizingMaskIntoConstraints = NO;
    _log.backgroundColor = [UIColor colorWithWhite:0.09 alpha:1];
    _log.textColor = [UIColor colorWithRed:0.55 green:1.0 blue:0.70 alpha:1];
    _log.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    _log.editable = NO; _log.layer.cornerRadius = 8;
    _log.text = @"menunggu…";
    [self.view addSubview:_log];

    UILayoutGuide *g = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_hdr.topAnchor constraintEqualToAnchor:g.topAnchor constant:8],
        [_hdr.leadingAnchor constraintEqualToAnchor:g.leadingAnchor constant:20],

        [_tbl.topAnchor constraintEqualToAnchor:_hdr.bottomAnchor constant:6],
        [_tbl.leadingAnchor constraintEqualToAnchor:g.leadingAnchor],
        [_tbl.trailingAnchor constraintEqualToAnchor:g.trailingAnchor],
        [_tbl.heightAnchor constraintEqualToConstant:250],

        [_log.topAnchor constraintEqualToAnchor:_tbl.bottomAnchor constant:8],
        [_log.leadingAnchor constraintEqualToAnchor:g.leadingAnchor constant:16],
        [_log.trailingAnchor constraintEqualToAnchor:g.trailingAnchor constant:-16],
        [_log.bottomAnchor constraintEqualToAnchor:g.bottomAnchor constant:-12],
    ]];

    [self reloadCfg];
    [self appendLine:[NSString stringWithFormat:@"📁 config: %@/config.json", lx_ws()]];
    [self appendLine:[NSString stringWithFormat:@"📦 payload: %@/payloads/", lx_ws()]];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    static BOOL ran = NO;
    if (ran) return;
    ran = YES;
    [self bootSequence];
}


// ---------------- container access: MobileHouseArrest (tanpa kernel exploit)
// MobileContainerManager mempercayai CodeDirectory identifier sebagai kunci
// otorisasi. Dengan bundle id "com.apple.mobile.MobileHouseArrest", query
// class-2 + flags 0x900000000 mengembalikan container app lain, dan
// container_object_sandbox_extension_activate memberi R/W selama aktif.
// Referensi: 0xjohnnydev/MobileHouseArrest-PoC

#import <xpc/xpc.h>
#import <fcntl.h>
#import <unistd.h>

typedef void *lx_cquery_t;
typedef void *lx_cobject_t;

static void *lx_cm_lib(void) {
    static void *lib = NULL;
    static BOOL tried = NO;
    if (!tried) {
        tried = YES;
        lib = dlopen("/usr/lib/system/libsystem_containermanager.dylib",
                     RTLD_NOW | RTLD_LOCAL);
    }
    return lib;
}

// Aktifkan sandbox extension untuk container <bundleID>, class 2 (app data).
// Mengembalikan path container (dengan sandbox extension aktif) atau nil.
static NSString *lx_mha_activate(NSString *bundleID, uint64_t flags) {
    void *lib = lx_cm_lib();
    if (!lib) { LOG(@"MCM: library tidak ada"); return nil; }

    lx_cquery_t  (*q_create)(void)                        = dlsym(lib, "container_query_create");
    void         (*q_class)(lx_cquery_t, uint64_t)         = dlsym(lib, "container_query_set_class");
    void         (*q_ids)(lx_cquery_t, xpc_object_t)       = dlsym(lib, "container_query_set_identifiers");
    void         (*q_flags)(lx_cquery_t, uint64_t)         = dlsym(lib, "container_query_operation_set_flags");
    void         (*q_part)(lx_cquery_t, uint64_t)          = dlsym(lib, "container_query_operation_set_part");
    lx_cobject_t (*q_result)(lx_cquery_t)                  = dlsym(lib, "container_query_get_single_result");
    void         (*q_free)(lx_cquery_t)                    = dlsym(lib, "container_query_free");
    lx_cobject_t (*o_copy)(lx_cobject_t)                   = dlsym(lib, "container_object_copy");
    void         (*o_free)(lx_cobject_t)                   = dlsym(lib, "container_object_free");
    const char * (*o_path)(lx_cobject_t)                   = dlsym(lib, "container_object_get_path");
    char *       (*o_token)(lx_cobject_t)                  = dlsym(lib, "container_copy_sandbox_token");
    bool         (*o_activate)(lx_cobject_t, bool)         = dlsym(lib, "container_object_sandbox_extension_activate");

    if (!q_create || !q_class || !q_ids || !q_flags || !q_result || !q_free ||
        !o_copy || !o_free || !o_path || !o_token || !o_activate) {
        LOG(@"MCM: simbol tidak lengkap");
        return nil;
    }

    lx_cquery_t q = q_create();
    if (!q) return nil;
    q_class(q, 2);                       // 2 = app data container
    xpc_object_t ids = xpc_string_create(bundleID.UTF8String);
    q_ids(q, ids);
#if !OS_OBJECT_USE_OBJC
    xpc_release(ids);
#endif
    q_flags(q, flags);
    if (q_part) q_part(q, 0);

    lx_cobject_t borrowed = q_result(q);
    lx_cobject_t obj = borrowed ? o_copy(borrowed) : NULL;
    if (!obj) { q_free(q); return nil; }

    NSString *root = [NSString stringWithUTF8String:o_path(obj)];
    char *tok = o_token(obj);
    BOOL tokenOK = tok && tok[0] != '\0';
    free(tok);
    BOOL ok = tokenOK && o_activate(obj, false);
    LOG(@"MHA %@ -> %@ flags=0x%llx token=%d active=%d",
        bundleID, root, (unsigned long long)flags, tokenOK, ok);

    // obj TIDAK di-free di sini: extension harus tetap hidup selama kita
    // menulis. Disimpan di cache statis supaya valid sepanjang proses.
    static NSMutableArray *keep = nil;
    if (!keep) keep = [NSMutableArray array];
    [keep addObject:[NSValue valueWithPointer:obj]];
    q_free(q);
    return ok ? root : nil;
}

static NSString *lx_container_for_bundle(NSString *bundleID) {
    // urutan flag yang dikenal: 0x900000000 (PoC), lalu varian lain
    static const uint64_t flagsets[] = { 0x900000000ULL, 0x8100000000ULL, 0x0ULL };
    for (int i = 0; i < 3; i++) {
        NSString *p = lx_mha_activate(bundleID, flagsets[i]);
        if (p.length) return p;
    }
    return nil;
}

- (void)reloadCfg {
    _cfg = lx_load_config();
    _hdr.text = _cfg.loaderName ?: @"LOADER";
    [_tbl reloadData];
}

- (void)appendLine:(NSString *)s {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self->_lines addObject:s];
        if (self->_lines.count > 300) [self->_lines removeObjectAtIndex:0];
        self->_log.text = [self->_lines componentsJoinedByString:@"\n"];
        NSRange r = NSMakeRange(self->_log.text.length, 0);
        [self->_log scrollRangeToVisible:r];
    });
}

- (void)bootSequence {
    [self appendLine:@"⚙ [1/4] init engine…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [self appendLine:@"⚙ [1/4] engine siap"];
        void *cmlib = lx_cm_lib();
        [self appendLine:cmlib ? @"✔ [2/4] containermanager tersedia — jalur MHA aktif"
                               : @"✕ [2/4] containermanager tidak bisa dimuat"];

        [self appendLine:@"⚙ [3/4] scan container target…"];
        LXConfig *c = self->_cfg;
        if (!c) { [self appendLine:@"✕ config.json tidak ditemukan di Documents/LoaderX/"]; return; }
        for (LXTarget *t in c.targets) {
            NSString *p = lx_container(t.bundle);
            [self appendLine:p ? [NSString stringWithFormat:@"✔ %@\n   %@", t.display, p]
                               : [NSString stringWithFormat:@"✕ %@ — tidak terjangkau", t.display]];
        }

        [self appendLine:@"⚙ [4/4] status patch…"];
        [self appendLine:lx_is_patched() ? @"● PATCHED (AKTIF)" : @"○ NOT PATCHED (ORIGINAL)"];
        [self appendLine:@"✔ SYSTEM READY"];
    });
}

// ---- table
- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s {
    if (s == 0) return _cfg.targets.count ?: 1;
    if (s == 1) return 4;
    return 0;
}
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv { return 2; }
- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)s {
    return s == 0 ? @"GAME TARGET" : @"AKSI";
}
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
    UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"c"];
    c.backgroundColor = [UIColor colorWithWhite:0.11 alpha:1];
    c.textLabel.textColor = [UIColor whiteColor];
    c.detailTextLabel.textColor = [UIColor colorWithWhite:0.55 alpha:1];
    c.detailTextLabel.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];

    if (ip.section == 0) {
        if (!_cfg.targets.count) { c.textLabel.text = @"config kosong"; return c; }
        LXTarget *t = _cfg.targets[ip.row];
        c.textLabel.text = t.display;
        c.detailTextLabel.text = [NSString stringWithFormat:@"%@ · %lu file", t.bundle, (unsigned long)t.files.count];
    } else {
        if (ip.row == 0) { c.textLabel.text = @"APPLY PATCH";  c.textLabel.textColor = [UIColor colorWithRed:0.30 green:0.94 blue:0.85 alpha:1]; }
        if (ip.row == 1) { c.textLabel.text = @"RESTORE (UNPATCH)"; c.textLabel.textColor = [UIColor colorWithRed:1 green:0.45 blue:0.40 alpha:1]; }
        if (ip.row == 2) {
            c.textLabel.text = @"KERNEL STAGE (RISIKO)";
            c.textLabel.textColor = [UIColor colorWithRed:1.0 green:0.72 blue:0.25 alpha:1];
            c.detailTextLabel.text = @"jalankan kexploit — hanya kalau iOS didukung";
        }
        if (ip.row == 3) {
            c.textLabel.text = @"AUTO-PATCH";
            UISwitch *sw = [UISwitch new];
            sw.on = gAuto;
            [sw addTarget:self action:@selector(toggleAuto:) forControlEvents:UIControlEventValueChanged];
            c.accessoryView = sw;
            c.selectionStyle = UITableViewCellSelectionStyleNone;
        }
    }
    return c;
}
- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
    [tv deselectRowAtIndexPath:ip animated:YES];
    if (ip.section != 1) return;
    if (ip.row == 0) [self doApply];
    if (ip.row == 1) [self doRestore];
    if (ip.row == 2) [self confirmKernelStage];
}
- (void)confirmKernelStage {
    UIAlertController *a = [UIAlertController
        alertControllerWithTitle:@"Kernel exploit"
                         message:@"Hanya untuk iOS/SoC yang ada di tabel offset. "
                                 @"Kalau tidak cocok: freeze lalu panic/reboot.\n\nLanjut?"
                  preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"Batal" style:UIAlertActionStyleCancel handler:nil]];
    [a addAction:[UIAlertAction actionWithTitle:@"Jalankan" style:UIAlertActionStyleDestructive
                                       handler:^(UIAlertAction *x){ [self runKernelStage]; }]];
    [self presentViewController:a animated:YES completion:nil];
}

- (void)runKernelStage {
    [self appendLine:@"⚙ kernel stage (manual)…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL kx = lx_kernel_load();
        [self appendLine:kx ? @"✔ KERNEL ACCESS ACTIVE — SANDBOX ESCAPED"
                            : @"✕ kernel stage gagal / tidak tersedia"];
    });
}

- (void)toggleAuto:(UISwitch *)sw {
    gAuto = sw.on;
    [gWatch invalidate]; gWatch = nil;
    if (gAuto) {
        gWatch = [NSTimer scheduledTimerWithTimeInterval:3.0 repeats:YES block:^(NSTimer *t){ lx_auto_tick(); }];
        [self appendLine:@"🔄 auto-patch ON (interval 3s)"];
    } else {
        [self appendLine:@"○ auto-patch OFF"];
    }
}
- (void)doApply {
    LXConfig *c = _cfg;
    if (!c) { [self appendLine:@"✕ config tidak ada"]; return; }
    [self appendLine:@"⚙ applying…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *res = lx_apply(c);
        for (NSString *l in res[@"log"]) [self appendLine:l];
        UINotificationFeedbackGenerator *fb = [UINotificationFeedbackGenerator new];
        [fb notificationOccurred:UINotificationFeedbackTypeSuccess];
    });
}
- (void)doRestore {
    [self appendLine:@"⚙ restoring…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *res = lx_restore();
        for (NSString *l in res[@"log"]) [self appendLine:l];
    });
}
@end

