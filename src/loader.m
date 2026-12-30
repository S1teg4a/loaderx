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
#import <CommonCrypto/CommonHMAC.h>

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
                @"payload": @"1.203.37119.4401.555_IOS_37674_P.pak",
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

// ============================================================ licensing (keyguard)
// Server menandatangani setiap respons: ECDSA P-256 atas "${X-Timestamp}.${body}".
// Public key di bawah adalah pasangan dari SIGNING_PRIVATE_KEY_JWK di worker.
// Kalau tanda tangan tidak valid → app berhenti (fail closed).

#import <Security/Security.h>

static NSString * const kLicenseURL   = @"https://keyguard-worker.rafaszmotenzy.workers.dev";
static NSString * const kPubKeyB64    = @"BKxeNBgrefdnCN14qYnXxHB+n+5YJ83n0l8TQktIZlPxzuAeX/CFfzH2BU0H86nO+vBBQ9RxWyuZ0oI44m7+Agc=";
static NSString * const kKeychainSvc  = @"com.hexsa.loaderx.license";
static NSString * const kKeychainAcct = @"token";

typedef NS_ENUM(NSInteger, LXLicenseState) {
    LXLicenseUnknown = 0,
    LXLicenseValid,
    LXLicenseInvalid,
    LXLicenseExpired,
    LXLicenseNetwork,
    LXLicenseTampered,
};

static NSString *lx_device_id(void) {
    NSString *v = UIDevice.currentDevice.identifierForVendor.UUIDString;
    return v.length ? v : @"unknown-device";
}

// ---- keychain
static void lx_kc_set(NSString *key, NSString *val) {
    NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                         (__bridge id)kSecAttrService: kKeychainSvc,
                         (__bridge id)kSecAttrAccount: key };
    SecItemDelete((__bridge CFDictionaryRef)q);
    if (!val) return;
    NSMutableDictionary *i = [q mutableCopy];
    i[(__bridge id)kSecValueData] = [val dataUsingEncoding:NSUTF8StringEncoding];
    i[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlock;
    SecItemAdd((__bridge CFDictionaryRef)i, NULL);
}
static NSString *lx_kc_get(NSString *key) {
    NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                         (__bridge id)kSecAttrService: kKeychainSvc,
                         (__bridge id)kSecAttrAccount: key,
                         (__bridge id)kSecReturnData: @YES,
                         (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne };
    CFTypeRef out = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &out) != errSecSuccess) return nil;
    NSData *d = (__bridge_transfer NSData *)out;
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

// ---- base64 / DER helpers
static NSData *lx_b64dec(NSString *s) {
    return [[NSData alloc] initWithBase64EncodedString:s
        options:NSDataBase64DecodingIgnoreUnknownCharacters];
}

// ubah DER (SEQUENCE{INTEGER r, INTEGER s}) ke raw 64 byte P1363 yang dipakai CryptoKit
static NSData *lx_der_to_p1363(NSData *der) {
    const uint8_t *p = der.bytes; NSUInteger n = der.length, i = 0;
    if (n < 8 || p[i++] != 0x30) return nil;
    if (p[i] & 0x80) i += 1 + (p[i] & 0x7f); else i += 1;
    if (i >= n || p[i++] != 0x02) return nil;
    NSUInteger lr = p[i++]; if (i + lr > n) return nil;
    const uint8_t *r = p + i; i += lr;
    if (i >= n || p[i++] != 0x02) return nil;
    NSUInteger ls = p[i++]; if (i + ls > n) return nil;
    const uint8_t *s = p + i;

    uint8_t out[64] = {0};
    NSUInteger ro = (lr > 32) ? lr - 32 : 0, so = (ls > 32) ? ls - 32 : 0;
    NSUInteger rl = lr - ro, sl = ls - so;
    if (rl > 32 || sl > 32) return nil;
    memcpy(out + (32 - rl), r + ro, rl);
    memcpy(out + 32 + (32 - sl), s + so, sl);
    return [NSData dataWithBytes:out length:64];
}

// verifikasi ECDSA P-256 (SHA-256) dengan public key tertanam
static BOOL lx_verify_sig(NSString *timestamp, NSData *body, NSString *sigB64) {
    NSData *x963 = lx_b64dec(kPubKeyB64);
    if (x963.length != 65 || ((const uint8_t *)x963.bytes)[0] != 0x04) return NO;
    NSData *der = lx_b64dec(sigB64);
    NSData *raw = lx_der_to_p1363(der);
    if (!raw) return NO;

    NSMutableData *msg = [NSMutableData data];
    [msg appendData:[timestamp dataUsingEncoding:NSUTF8StringEncoding]];
    [msg appendBytes:"." length:1];
    [msg appendData:body];

    NSDictionary *attrs = @{
        (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
        (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPublic,
        (__bridge id)kSecAttrKeySizeInBits: @256,
    };
    CFErrorRef err = NULL;
    SecKeyRef pk = SecKeyCreateWithData((__bridge CFDataRef)x963,
                                        (__bridge CFDictionaryRef)attrs, &err);
    if (!pk) { if (err) CFRelease(err); return NO; }

    BOOL ok = NO;
    if (@available(iOS 10.0, *)) {
        SecKeyAlgorithm alg = kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
        ok = SecKeyVerifySignature(pk, alg, (__bridge CFDataRef)msg,
                                   (__bridge CFDataRef)der, &err);
    }
    CFRelease(pk);
    if (err) CFRelease(err);
    return ok;
}

// ---- grace period: izinkan offline sebentar setelah verifikasi terakhir sukses
static NSString * const kGraceKey = @"grace_until";

static void lx_grace_stamp(void) {
    NSTimeInterval until = [[NSDate date] timeIntervalSince1970] + 48 * 3600;
    lx_kc_set(kGraceKey, [NSString stringWithFormat:@"%.0f", until]);
}
static BOOL lx_grace_ok(void) {
    NSString *v = lx_kc_get(kGraceKey);
    if (!v.length) return NO;
    return [[NSDate date] timeIntervalSince1970] < v.doubleValue;
}
static void lx_grace_clear(void) { lx_kc_set(kGraceKey, nil); }

// ---- validasi ke server
static LXLicenseState lx_validate(NSString *key, NSDictionary **outInfo, NSString **outMsg) {
    if (!key.length) { if (outMsg) *outMsg = @"key kosong"; return LXLicenseInvalid; }

    NSURL *u = [NSURL URLWithString:[kLicenseURL stringByAppendingString:@"/api/validate"]];
    NSMutableURLRequest *rq = [NSMutableURLRequest requestWithURL:u];
    rq.HTTPMethod = @"POST";
    rq.timeoutInterval = 20;
    [rq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{ @"key": key,
                            @"device_id": lx_device_id(),
                            @"device_label": UIDevice.currentDevice.name ?: @"iOS" };
    rq.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];

    __block NSData *data = nil; __block NSHTTPURLResponse *resp = nil; __block NSError *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[NSURLSession.sharedSession dataTaskWithRequest:rq
        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            data = d; resp = (NSHTTPURLResponse *)r; err = e;
            dispatch_semaphore_signal(sem);
        }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC));

    if (err || !data) { if (outMsg) *outMsg = @"tidak bisa menghubungi server"; return LXLicenseNetwork; }

    NSString *ts  = [resp valueForHTTPHeaderField:@"X-Timestamp"];
    NSString *sig = [resp valueForHTTPHeaderField:@"X-Signature"];
    if (!ts.length || !sig.length) {
        if (outMsg) *outMsg = @"respons tidak bertanda tangan";
        return LXLicenseTampered;
    }
    if (!lx_verify_sig(ts, data, sig)) {
        if (outMsg) *outMsg = @"tanda tangan tidak valid — server palsu?";
        return LXLicenseTampered;
    }

    NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![j isKindOfClass:NSDictionary.class]) {
        if (outMsg) *outMsg = @"respons bukan JSON";
        return LXLicenseTampered;
    }
    if (outInfo) *outInfo = j;

    if ([j[@"valid"] boolValue]) return LXLicenseValid;

    NSString *reason = j[@"reason"] ?: @"ditolak";
    if (outMsg) *outMsg = reason;
    if ([reason containsString:@"expire"]) return LXLicenseExpired;
    return LXLicenseInvalid;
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
        NSUInteger budget = 3000;                 // jangan habiskan watchdog budget
        for (NSString *uuid in items) {
            if (budget-- == 0) { LOG(@"plist scan: batas entri tercapai"); break; }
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

#if __has_include(<xpc/xpc.h>)
#import <xpc/xpc.h>
#else
// SDK theos iPhoneOS16.5 tidak membawa header xpc; deklarasikan minimal.
typedef void *xpc_object_t;
extern xpc_object_t xpc_string_create(const char *string);
extern void xpc_release(xpc_object_t object);
#endif

// ---------------------------------------------------------------- MCM ABI
// Semua simbol container_* dipanggil ulang lewat satu tabel yang bertipe benar.
// Bug lama: container_query_set_class dan ..._set_part dideklarasikan menerima
// uint64_t/unsigned pada fungsi yang sebenarnya memakai enum 32-bit, dan
// container_query_get_single_result dianggap mengembalikan `void *` hasil copy
// padahal objeknya dipinjam. Di iOS 27 daemon memvalidasi parameter lebih
// ketat; hasil query yang tidak valid diteruskan ke container_object_copy dan
// prosesnya mati tepat saat tombol inject ditekan.
typedef void        *(*lx_fn_q_create)(void);
typedef void         (*lx_fn_q_u32)(void *, uint32_t);
typedef void         (*lx_fn_q_u64)(void *, uint64_t);
typedef void         (*lx_fn_q_obj)(void *, xpc_object_t);
typedef void         (*lx_fn_q_cstr)(void *, const char *);
typedef void        *(*lx_fn_q_ptr)(void *);
typedef void         (*lx_fn_q_void)(void *);
typedef void        *(*lx_fn_o_copy)(void *);
typedef const char  *(*lx_fn_o_cstr)(void *);
typedef char        *(*lx_fn_o_token)(void *);
typedef bool         (*lx_fn_o_act)(void *, bool);
typedef void         (*lx_fn_o_void)(void *);
typedef int64_t      (*lx_fn_sbx_consume)(const char *);
typedef int          (*lx_fn_sbx_release)(int64_t);

typedef struct {
    void *lib;
    lx_fn_q_create  q_create;
    lx_fn_q_u32     q_class;
    lx_fn_q_obj     q_ident;
    lx_fn_q_obj     q_group_ident;
    lx_fn_q_u64     q_flags;
    lx_fn_q_u32     q_part;
    lx_fn_q_cstr    q_part_domain;
    lx_fn_q_ptr     q_single;
    bool           (*q_iterate)(void *, bool (^)(void *));
    lx_fn_q_ptr     q_last_error;
    lx_fn_q_void    q_free;
    lx_fn_o_copy    o_copy;
    lx_fn_o_cstr    o_path;
    lx_fn_o_cstr    o_ident;
    lx_fn_o_token   o_token;
    lx_fn_o_act     o_activate;
    lx_fn_o_void    o_free;
    lx_fn_sbx_consume sbx_consume;
    lx_fn_sbx_release sbx_release;
    BOOL ready;
} lx_mcm_api;

static lx_mcm_api gMCM;
static BOOL gMCMInit = NO;

static lx_mcm_api *lx_mcm(void) {
    if (gMCMInit) return gMCM.ready ? &gMCM : NULL;
    gMCMInit = YES;
    void *h = dlopen("/usr/lib/system/libsystem_containermanager.dylib",
                     RTLD_NOW | RTLD_LOCAL);
    if (!h) { LOG(@"MCM dlopen gagal: %s", dlerror()); return NULL; }
    gMCM.lib = h;
#define LXF(f, n) gMCM.f = (__typeof(gMCM.f))dlsym(h, n)
    LXF(q_create,       "container_query_create");
    LXF(q_class,        "container_query_set_class");
    LXF(q_ident,        "container_query_set_identifiers");
    LXF(q_group_ident,  "container_query_set_group_identifiers");
    LXF(q_flags,        "container_query_operation_set_flags");
    LXF(q_part,         "container_query_operation_set_part");
    LXF(q_part_domain,  "container_query_operation_set_part_domain");
    LXF(q_single,       "container_query_get_single_result");
    LXF(q_iterate,      "container_query_iterate_results_sync");
    LXF(q_last_error,   "container_query_get_last_error");
    LXF(q_free,         "container_query_free");
    LXF(o_copy,         "container_object_copy");
    LXF(o_path,         "container_object_get_path");
    LXF(o_ident,        "container_object_get_identifier");
    LXF(o_token,        "container_copy_sandbox_token");
    LXF(o_activate,     "container_object_sandbox_extension_activate");
    LXF(o_free,         "container_object_free");
#undef LXF
    gMCM.sbx_consume = (lx_fn_sbx_consume)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    gMCM.sbx_release = (lx_fn_sbx_release)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
    gMCM.ready = gMCM.q_create && gMCM.q_class && gMCM.q_single && gMCM.q_free &&
                 gMCM.o_copy && gMCM.o_path && gMCM.o_free && gMCM.sbx_consume;
    if (!gMCM.ready) LOG(@"MCM: simbol wajib tidak lengkap");
    return gMCM.ready ? &gMCM : NULL;
}

static void *lx_cm_lib(void) {
    lx_mcm_api *m = lx_mcm();
    return m ? m->lib : NULL;
}

// Handle extension dipegang sampai proses berakhir. Kalau di-release,
// path-nya langsung tidak bisa dibaca lagi di tengah routine.
static NSMutableArray<NSNumber *> *gSbxHandles = nil;
static NSMutableArray<NSString *> *gPathKeep  = nil;

static void lx_hold_handle(int64_t h) {
    if (h < 0) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gSbxHandles = [NSMutableArray array]; });
    @synchronized (gSbxHandles) { [gSbxHandles addObject:@(h)]; }
}
static void lx_keep_path(NSString *p) {
    if (!p.length) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gPathKeep = [NSMutableArray array]; });
    @synchronized (gPathKeep) { [gPathKeep addObject:p]; }
}

// ---- MobileHouseArrest: identity route (iOS <= 26.6)
static NSString *lx_mha_activate(NSString *bundleID, uint64_t flags) {
    lx_mcm_api *m = lx_mcm();
    if (!m) return nil;

    void *q = m->q_create();
    if (!q) return nil;
    m->q_class(q, 2);                            // MCM_APP_DATA_CONTAINER
    xpc_object_t ids = xpc_string_create(bundleID.UTF8String);
    if (m->q_ident) m->q_ident(q, ids);
    m->q_flags(q, flags);
    if (m->q_part) m->q_part(q, 0);

    void *borrowed = m->q_single(q);
    if (!borrowed) {
        void *err = m->q_last_error ? m->q_last_error(q) : NULL;
        LOG(@"MHA %@: query ditolak (flags=0x%llx err=%p)", bundleID,
            (unsigned long long)flags, err);
        m->q_free(q);
        return nil;
    }
    void *obj = m->o_copy(borrowed);
    if (!obj) { m->q_free(q); return nil; }

    const char *raw = m->o_path(obj);
    if (!raw || raw[0] != '/') {
        // iOS 27 mengembalikan objek tanpa path. Bug lama di sini:
        // [NSString stringWithUTF8String:NULL] -> NSInvalidArgumentException
        // yang tidak tertangkap -> app force close saat inject.
        LOG(@"MHA %@: objek tanpa path (flags=0x%llx)", bundleID, (unsigned long long)flags);
        m->o_free(obj);
        m->q_free(q);
        return nil;
    }
    NSString *root = [NSString stringWithUTF8String:raw];
    lx_keep_path(root);

    int64_t handle = -1;
    if (m->o_token) {
        char *tok = m->o_token(obj);
        if (tok) {
            if (tok[0]) handle = m->sbx_consume(tok);
            free(tok);
        }
    }
    if (handle < 0 && m->o_activate) {
        if (m->o_activate(obj, false)) LOG(@"MHA %@: activate bawaan OK", bundleID);
    }
    lx_hold_handle(handle);

    LOG(@"MHA %@ -> %@ flags=0x%llx token=%lld", bundleID, root,
        (unsigned long long)flags, (long long)handle);

    // obj sengaja tidak di-free: extension bisa menempel pada objek itu.
    static NSMutableArray *keep = nil;
    static dispatch_once_t onceK;
    dispatch_once(&onceK, ^{ keep = [NSMutableArray array]; });
    @synchronized (keep) { [keep addObject:[NSValue valueWithPointer:obj]]; }

    m->q_free(q);
    return root;
}

static NSString *lx_container_for_bundle(NSString *bundleID) {
    // flags lama dipertahankan (0x900000000 bekerja di 26.x), ditambah kandidat
    // lain supaya build baru tetap dapat path kalau perilaku daemon berubah.
    static const uint64_t fs[] = { 0x900000000ULL, 0x8100000000ULL, 0x9000000000ULL, 0x0ULL };
    for (unsigned i = 0; i < sizeof(fs) / sizeof(fs[0]); i++) {
        NSString *p = lx_mha_activate(bundleID, fs[i]);
        if (p.length) return p;
    }
    return nil;
}

// ---- bad_query: part-domain traversal (iOS 26.4+ / 27.x)
// Base untuk class 13 adalah Library/Caches milik systemgroup MobileGestalt,
// untuk class 7 adalah Library/Caches milik app group sendiri. Jumlah ".."
// harus dihitung dari kedalaman masing-masing base, bukan ditebak.
#define LX_HOPS_SYSGROUP 8
#define LX_HOPS_APPGROUP 9

static NSString *lx_part_domain(NSString *target, int hops) {
    if (![target hasPrefix:@"/"]) return nil;
    // Bentuk persis seperti referensi: ".." x n lalu path absolut ("/" menyatu),
    // bukan "../" x n + "/path" — daemon membandingkan string, dua garis miring
    // membuat traversal ditolak.
    NSMutableString *s = [NSMutableString stringWithCapacity:target.length + hops * 3];
    [s appendString:@".."];
    for (int i = 1; i < hops; i++) [s appendString:@"/.."];
    [s appendString:target];
    return s;
}

static int64_t lx_bad_query(NSString *target, uint32_t cls, NSString *groupID, uint64_t flags) {
    lx_mcm_api *m = lx_mcm();
    if (!m || !m->q_part_domain || !m->o_token) return -1;
    if (![target hasPrefix:@"/"] || !groupID.length) return -255;

    NSString *domain = lx_part_domain(target, cls == 13 ? LX_HOPS_SYSGROUP : LX_HOPS_APPGROUP);
    if (!domain.length) return -1;

    void *q = m->q_create();
    if (!q) return -2;
    m->q_class(q, cls);
    xpc_object_t ids = xpc_string_create(groupID.UTF8String);
    if (m->q_group_ident) m->q_group_ident(q, ids);
    else if (m->q_ident)  m->q_ident(q, ids);
    if (m->q_part) m->q_part(q, 3);              // Library/Caches
    m->q_part_domain(q, domain.fileSystemRepresentation);
    m->q_flags(q, flags);

    int64_t handle = -3;
    // hasil query_get_single_result DIPINJAM oleh query: jangan object_free,
    // cukup query_free setelah token di-consume (kalau di-free dua kali,
    // daemon crash dan aplikasi ikut mati).
    void *res = m->q_single(q);
    if (res) {
        char *tok = m->o_token(res);
        if (tok) {
            if (tok[0]) handle = m->sbx_consume(tok);
            free(tok);
        }
    }
    m->q_free(q);
    return handle;
}

// ---------------------------------------------------------------- worse_query
// Varian yang butuh App Group milik sendiri: sandbox mengizinkan symlink dibuat
// di dalam Library/Caches app group, lalu daemon memberi token untuk path hasil
// resolve symlink itu. Dipakai sebagai rute kedua karena sebagian build iOS 27
// menolak traversal part-domain tapi masih menerima symlink.
static int64_t lx_worse_query(NSString *target, NSString *group, BOOL altFlags) {
    lx_mcm_api *m = lx_mcm();
    if (!m || !m->q_group_ident || !m->q_part || !m->o_token) return -1;
    if (!group.length || !target.length) return -1;

    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *groot = [fm containerURLForSecurityApplicationGroupIdentifier:group];
    if (!groot) return -1;
    NSString *caches = [[groot URLByAppendingPathComponent:@"Library/Caches"] path];

    void *q = m->q_create();
    if (!q) return -1;
    m->q_class(q, 7);
    xpc_object_t ids = xpc_string_create(group.UTF8String);
    m->q_group_ident(q, ids);
    m->q_part(q, 3);                                   // Library/Caches
    m->q_flags(q, altFlags ? 0x0000000800000000ULL : 0x0000008000000000ULL);

    [fm removeItemAtPath:caches error:NULL];
    if (![fm createSymbolicLinkAtPath:caches withDestinationPath:target error:NULL]) {
        m->q_free(q);
        return -4;
    }

    int64_t handle = -5;
    void *res = m->q_single(q);
    if (res) {
        char *tok = m->o_token(res);
        if (tok) {
            if (tok[0]) handle = m->sbx_consume(tok);
            free(tok);
        }
    }
    m->q_free(q);

    // kembalikan Library/Caches menjadi direktori biasa
    [fm removeItemAtPath:caches error:NULL];
    [fm createDirectoryAtPath:caches withIntermediateDirectories:YES attributes:nil error:NULL];
    return handle;
}

// Minta extension untuk SATU path (extension bersifat per-path, bukan rekursif).
// Dipakai sebelum menulis/membaca berkas di container aplikasi lain.
static NSString *lx_own_group_id(void);   // definisi di bawah, dipakai lx_grant
static BOOL lx_grant(NSString *path) {
    if (!path.length) return NO;
    // sudah di dalam container sendiri?
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *bundlePath = NSBundle.mainBundle.bundlePath;
    if ([path hasPrefix:docs] || [path hasPrefix:bundlePath]) return YES;

    NSString *sysGroup = @"systemgroup.com.apple.mobilegestaltcache";
    NSString *own = lx_own_group_id();

    int64_t h = lx_bad_query(path, 13, sysGroup, 0x0000008000000000ULL);
    if (h < 0 && own.length)
        h = lx_worse_query(path, own, NO);
    if (h < 0 && own.length)
        h = lx_worse_query(path, own, YES);
    if (h < 0 && own.length)
        h = lx_bad_query(path, 7, own, 0x0000009000000000ULL);
    if (h < 0 && own.length)
        h = lx_bad_query(path, 7, own, 0x0000000800000000ULL);
    if (h >= 0) {
        lx_hold_handle(h);
        LOG(@"extension %@ (h=%lld)", path.lastPathComponent, (long long)h);
        return YES;
    }
    LOG(@"extension gagal: %@", path);
    return NO;
}

// path ini harus ditulis dengan cara non-atomik: writeToFile atomic membuat
// berkas sementara di direktori yang sama, dan namanya tidak punya extension.
// Masuk ke container app lain saat restore = satu-satunya tempat yang masih
// bisa force close (daemon/sandbox menolak di tengah perulangan). Default MATI:
// path tergeser satu folder lebih aman daripada app yang mati saat reset.
static BOOL gRestoreTouch = NO;
static void lx_set_restore_touch(BOOL v) { gRestoreTouch = v; }
static BOOL lx_restore_touch(void) { return gRestoreTouch; }

// log ringkas per langkah: berkas kerja di Documents supaya bisa dikirim balik
static void lx_log_step(int ok, NSString *name, NSString *detail) {
    NSString *p = [lx_ws() stringByAppendingPathComponent:@"steps.log"];
    NSString *line = [NSString stringWithFormat:@"%@@ %@%@%@\n",
                      [NSDate date], ok ? @"OK  " : @"FAIL", name,
                      detail.length ? [@" — " stringByAppendingString:detail] : @""];
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:p];
    if (fh) { [fh seekToEndOfFile]; [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]]; [fh closeFile]; }
    else { [line writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:NULL]; }
    LOG(@"%@", line);
}

static BOOL lx_need_raw_write(NSString *dest) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return !([dest hasPrefix:docs] || [dest hasPrefix:NSBundle.mainBundle.bundlePath]);
}

// ---- MCM biasa (tanpa extension)
static NSString *lx_resolve_via_mcm(NSString *bundleID) {
    lx_mcm_api *m = lx_mcm();
    if (!m) return nil;
    static const uint32_t classes[] = { 2, 4, 6 };
    for (unsigned ci = 0; ci < 3; ci++) {
        for (uint32_t part = 0; part <= 2; part++) {
            void *q = m->q_create();
            if (!q) continue;
            m->q_class(q, classes[ci]);
            xpc_object_t ids = xpc_string_create(bundleID.UTF8String);
            if (m->q_ident) m->q_ident(q, ids);
            if (m->q_part) m->q_part(q, part);
            m->q_flags(q, 1ULL);
            void *res = m->q_single(q);
            if (res) {
                void *obj = m->o_copy(res);
                if (obj) {
                    const char *p = m->o_path(obj);
                    NSString *out = (p && p[0] == '/') ? [NSString stringWithUTF8String:p] : nil;
                    m->o_free(obj);
                    if (out.length) { lx_keep_path(out); m->q_free(q); 
                        LOG(@"MCM resolve %@ -> %@ (cls=%u part=%u)", bundleID, out, classes[ci], part);
                        return out; }
                }
            }
            m->q_free(q);
        }
    }
    LOG(@"MCM gagal resolve %@", bundleID);
    return nil;
}

// Daftar identifier container per class. Di iOS 26/27 jalur ini sering kosong
// (butuh entitlement), tapi kalau berhasil: tidak perlu inode scan sama sekali.
static NSArray<NSString *> *lx_list_identifiers(uint32_t cls, uint64_t flags, NSUInteger limit) {
    lx_mcm_api *m = lx_mcm();
    if (!m || !m->q_iterate || !m->o_ident) return @[];
    void *q = m->q_create();
    if (!q) return @[];
    m->q_class(q, cls);
    m->q_flags(q, flags);
    if (m->q_part) m->q_part(q, 0);
    NSMutableArray *out = [NSMutableArray array];
    m->q_iterate(q, ^bool(void *obj) {
        const char *id = obj ? m->o_ident(obj) : NULL;
        if (id && id[0]) {
            @autoreleasepool {
                NSString *v = [NSString stringWithUTF8String:id];
                if (v.length && ![out containsObject:v]) [out addObject:v];
            }
        }
        return out.count < limit;
    });
    m->q_free(q);
    return out;
}

static NSString *lx_own_group_id(void) {
    NSString *g = [NSBundle.mainBundle objectForInfoDictionaryKey:@"AppGroupBadQuery"];
    if ([g isKindOfClass:NSString.class] && g.length) {
        NSURL *u = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:g];
        if (u) return g;
    }
    NSArray *cands = @[ @"group.com.hexsa.loaderx", @"group.hexsa.LoaderX",
                        @"group.com.apple.mobile.MobileHouseArrest",
                        @"group.com.hexsa.loader" ];
    for (NSString *c in cands) {
        NSURL *u = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:c];
        if (u) return c;
    }
    return nil;
}

// ---------------------------------------------------------------- fsgetpath
// Enum fsgetpath tidak butuh extension: syscall-nya bekerja di level filesystem.
// Dipakai untuk menemukan UUID container saat extension untuk direktori induk
// ditolak. Hanya memberi nama/lokasi, isi file tetap butuh extension.
#include <sys/mount.h>
#include <sys/fsgetpath.h>

// Scan inode TIDAK boleh tanpa batas: 600k fsgetpath = puluhan detik dan iOS
// membunuh app (terlihat sebagai force close). Batas + cache + deadline.
NSArray<NSString *> *lx_list_dir_by_inode(NSString *dir, int64_t start, int64_t end) {
    NSMutableArray *out = [NSMutableArray array];
    struct statfs sfs;
    if (statfs(dir.fileSystemRepresentation, &sfs) != 0) return out;
    fsid_t fsid = sfs.f_fsid;

    const char *prefix = dir.fileSystemRepresentation;
    size_t plen = strlen(prefix);
    char buf[1024];
    NSUInteger budget = 120000;                     // kira-kira 2-4 detik
    NSTimeInterval deadline = [NSDate date].timeIntervalSince1970 + 6.0;

    for (int64_t ino = start; ino <= end && budget > 0; ino++, budget--) {
        if ((budget & 0x3FFF) == 0 &&
            [NSDate date].timeIntervalSince1970 > deadline) {
            LOG(@"inode scan: deadline tercapai di ino=%lld", (long long)ino);
            break;
        }
        ssize_t n = fsgetpath(buf, sizeof(buf), &fsid, (uint64_t)ino);
        if (n <= 0) continue;
        const char *p = buf;
        if (strncmp(p, "/private/var/", 13) == 0) p += 8;
        if (strncmp(p, prefix, plen) != 0 || p[plen] != '/') continue;
        if (strchr(p + plen + 1, '/')) continue;
        @autoreleasepool {
            NSString *name = [NSString stringWithUTF8String:p + plen + 1];
            if (name.length && ![out containsObject:name]) [out addObject:name];
        }
    }
    return out;
}

// UUID container per bundle di-cache: scan hanya sekali per instalasi game,
// sesudah itu boot dan inject tidak menyentuh fsgetpath lagi.
static NSString *lx_uuid_cache_path(void) {
    return [lx_ws() stringByAppendingPathComponent:@"containers.json"];
}
static NSString *lx_uuid_cache_get(NSString *bundleID) {
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:lx_uuid_cache_path()];
    if (![d isKindOfClass:NSDictionary.class]) {
        NSData *raw = [NSData dataWithContentsOfFile:lx_uuid_cache_path()];
        d = raw ? [NSJSONSerialization JSONObjectWithData:raw options:0 error:NULL] : nil;
    }
    NSString *v = d[bundleID];
    if (![v isKindOfClass:NSString.class] || !v.length) return nil;
    return [NSFileManager.defaultManager fileExistsAtPath:v] ? v : nil;
}
static void lx_uuid_cache_set(NSString *bundleID, NSString *uuidPath) {
    if (!bundleID.length || !uuidPath.length) return;
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    NSData *raw = [NSData dataWithContentsOfFile:lx_uuid_cache_path()];
    id old = raw ? [NSJSONSerialization JSONObjectWithData:raw options:0 error:NULL] : nil;
    if ([old isKindOfClass:NSDictionary.class]) [d addEntriesFromDictionary:old];
    d[bundleID] = uuidPath;
    NSData *out = [NSJSONSerialization dataWithJSONObject:d options:0 error:NULL];
    [out writeToFile:lx_uuid_cache_path() atomically:YES];
}

static NSString *lx_uuid_via_traversal(NSString *bundleID) {
    // 0) cache: kalau container pernah ditemukan, jangan scan lagi.
    NSString *cached = lx_uuid_cache_get(bundleID);
    if (cached.length) {
        LOG(@"traversal: cache %@ -> %@", bundleID, cached);
        return cached;
    }
    // Rute utama TIDAK butuh app group: class 13 berangkat dari Library/Caches
    // milik systemgroup MobileGestalt, jadi cukup entitlement kosong.
    NSString *own = lx_own_group_id();
    NSArray *bases = @[ @"/private/var/mobile/Containers/Data/Application",
                        @"/var/mobile/Containers/Data/Application" ];
    NSString *sysGroup = @"systemgroup.com.apple.mobilegestaltcache";
    NSFileManager *fm = NSFileManager.defaultManager;

    for (NSString *base in bases) {
        NSMutableArray<NSString *> *cands = [NSMutableArray array];

        // a) extension untuk direktori induk (jarang berhasil: extension per-path)
        int64_t h0 = lx_bad_query(base, 13, sysGroup, 0x0000008000000000ULL);
        if (h0 >= 0) {
            lx_hold_handle(h0);
            NSArray *items = [fm contentsOfDirectoryAtPath:base error:NULL];
            for (NSString *u in items) [cands addObject:u];
        }
        // b) inode scan: tidak butuh extension sama sekali
        if (!cands.count) {
            NSArray *items = lx_list_dir_by_inode(base, 1, 400000);
            for (NSString *u in items) [cands addObject:u];
        }
        if (!cands.count) {
            // identifier container langsung dari daemon (kalau diizinkan)
            NSArray *ids = lx_list_identifiers(2, 0x100000000ULL, 4000);
            if (ids.count) {
                LOG(@"MCM iterate class2: %lu identifier", (unsigned long)ids.count);
                if ([ids containsObject:bundleID]) {
                    // kita tahu bundle ada; UUID tetap perlu metadata, lanjut scan
                }
            }
            LOG(@"traversal: tidak ada UUID terbaca di %@", base);
            continue;
        }
        LOG(@"traversal: %lu kandidat container di %@", (unsigned long)cands.count, base);

        for (NSString *uuid in cands) {
            @autoreleasepool {
                NSString *dir = [base stringByAppendingPathComponent:uuid];
                NSString *meta = [dir stringByAppendingPathComponent:
                                  @".com.apple.mobile_container_manager.metadata.plist"];

                // metadata file butuh extension sendiri (per-path)
                int64_t hm = lx_bad_query(meta, 13, sysGroup, 0x0000008000000000ULL);
                if (hm < 0 && own.length)
                    hm = lx_bad_query(meta, 7, own, 0x0000009000000000ULL);
                if (hm < 0) continue;
                lx_hold_handle(hm);

                NSDictionary *md = [NSDictionary dictionaryWithContentsOfFile:meta];
                if (![md isKindOfClass:NSDictionary.class]) continue;
                if (![md[@"MCMMetadataIdentifier"] isEqual:bundleID]) continue;

                int64_t hd = lx_bad_query(dir, 13, sysGroup, 0x0000008000000000ULL);
                if (hd < 0 && own.length)
                    hd = lx_bad_query(dir, 7, own, 0x0000009000000000ULL);
                LOG(@"traversal: cocok %@ -> %@ extension=%lld", bundleID, dir, (long long)hd);
                if (hd < 0) {
                    // extension gagal: path tetap benar, coba tulis lewat rutin
                    // biasa (mungkin ditolak, tapi jangan bikin app mati).
                    lx_keep_path(dir);
                    return dir;
                }
                lx_hold_handle(hd);
                lx_keep_path(dir);
                lx_uuid_cache_set(bundleID, dir);
                return dir;
            }
        }
    }
    return nil;
}

// ------------------------------------------------------------ versi iOS
static int lx_major(void)   { return (int)NSProcessInfo.processInfo.operatingSystemVersion.majorVersion; }
static int lx_minor(void)   { return (int)NSProcessInfo.processInfo.operatingSystemVersion.minorVersion; }

// Rute yang dipakai bergantung versi, dan urutannya dibalik per generasi:
//  - iOS <= 26.3 : identitas MHA masih jalan -> coba itu dulu
//  - iOS 26.4+ / 27 : MHA dipatch, traversal part-domain yang menghasilkan token
// Kalau urutannya salah, tiap rute mati memakan waktu dan query yang gagal
// beruntun tetap mengganggu daemon.
static NSString *lx_container(NSString *bundleID) {
    const int maj = lx_major(), min = lx_minor();
    const BOOL mhaAlive = (maj < 26) || (maj == 26 && min < 4);

    if (mhaAlive) {
        NSString *mha = lx_container_for_bundle(bundleID);
        if (mha.length) { LOG(@"container via MHA: %@", mha); return mha; }
    }

    NSString *p = lx_resolve_via_plist(bundleID);
    if (p) { LOG(@"container via plist scan: %@", p); return p; }

    NSString *bq = lx_uuid_via_traversal(bundleID);
    if (bq.length) { LOG(@"container via traversal: %@", bq); return bq; }

    // 26.x awal: traversal bisa ditolak, identitas MHA masih hidup
    if (!mhaAlive) {
        NSString *mha = lx_container_for_bundle(bundleID);
        if (mha.length) { LOG(@"container via MHA (fallback): %@", mha); return mha; }
    }

    NSString *m = lx_resolve_via_mcm(bundleID);
    if (m) LOG(@"container via MCM: %@", m);
    return m;
}

// ============================================================ patch / restore
// ---- dekripsi paket tertanam: pak.enc + kunci dari server
// format: "HXPK" | ver(1) | IV(12) | ciphertext | tag(16)
// HMAC-SHA256 manual (tidak bergantung CommonHMAC.h)
static NSData *lx_hmac_sha256(NSData *key, NSData *msg) {
    const size_t B = 64;
    uint8_t k[64] = {0};
    if (key.length > B) {
        unsigned char dg[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(key.bytes, (CC_LONG)key.length, dg);
        memcpy(k, dg, CC_SHA256_DIGEST_LENGTH);
    } else {
        memcpy(k, key.bytes, key.length);
    }
    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < B; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }

    CC_SHA256_CTX c;
    unsigned char inner[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Init(&c);
    CC_SHA256_Update(&c, ipad, (CC_LONG)B);
    CC_SHA256_Update(&c, msg.bytes, (CC_LONG)msg.length);
    CC_SHA256_Final(inner, &c);

    unsigned char outer[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Init(&c);
    CC_SHA256_Update(&c, opad, (CC_LONG)B);
    CC_SHA256_Update(&c, inner, CC_SHA256_DIGEST_LENGTH);
    CC_SHA256_Final(outer, &c);

    return [NSData dataWithBytes:outer length:CC_SHA256_DIGEST_LENGTH];
}

// format: "HXPK" | ver(1)=2 | IV(16) | ciphertext | HMAC-SHA256(32)
// AES-256-CBC + HMAC (encrypt-then-MAC). Tidak bergantung pada API private.
static NSData *lx_decrypt_bundle_pak(NSData *enc, NSData *key) {
    if (enc.length < 4 + 1 + 16 + 32 || key.length != 32) return nil;
    const uint8_t *p = enc.bytes;
    if (memcmp(p, "HXPK", 4) != 0) { LOG(@"pak.enc: magic salah"); return nil; }
    if (p[4] != 2) { LOG(@"pak.enc: versi %u tidak didukung", p[4]); return nil; }

    NSData *iv  = [enc subdataWithRange:NSMakeRange(5, 16)];
    NSUInteger ctLen = enc.length - 5 - 16 - 32;
    NSData *ct  = [enc subdataWithRange:NSMakeRange(21, ctLen)];
    NSData *mac = [enc subdataWithRange:NSMakeRange(enc.length - 32, 32)];

    // 1) verifikasi HMAC dulu (encrypt-then-MAC)
    NSMutableData *macKeyInput = [NSMutableData dataWithData:key];
    [macKeyInput appendBytes:"mac" length:3];
    NSData *macKey = nil;
    {
        unsigned char dg[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(macKeyInput.bytes, (CC_LONG)macKeyInput.length, dg);
        macKey = [NSData dataWithBytes:dg length:CC_SHA256_DIGEST_LENGTH];
    }
    NSMutableData *macData = [NSMutableData dataWithData:iv];
    [macData appendData:ct];
    NSData *expect = lx_hmac_sha256(macKey, macData);
    if (![expect isEqualToData:mac]) {
        LOG(@"pak.enc: MAC tidak cocok — berkas rusak atau kunci salah");
        return nil;
    }

    // 2) dekripsi
    size_t outLen = ctLen + kCCBlockSizeAES128;
    NSMutableData *out = [NSMutableData dataWithLength:outLen];
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                 key.bytes, key.length,
                                 iv.bytes,
                                 ct.bytes, ct.length,
                                 out.mutableBytes, out.length, &moved);
    if (st != kCCSuccess) { LOG(@"AES-CBC gagal: %d", (int)st); return nil; }
    LOG(@"paket didekripsi: %zu byte", moved);
    return [out subdataWithRange:NSMakeRange(0, moved)];
}

// kunci paket dari server (butuh lisensi valid)
static NSData *lx_fetch_pak_key(NSString *licKey) {
    if (!licKey.length) return nil;
    NSURL *u = [NSURL URLWithString:[kLicenseURL stringByAppendingString:@"/api/package"]];
    NSMutableURLRequest *rq = [NSMutableURLRequest requestWithURL:u];
    rq.HTTPMethod = @"POST";
    rq.timeoutInterval = 25;
    [rq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{ @"key": licKey, @"device_id": lx_device_id(),
                            @"package_id": @"df" };
    rq.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];

    __block NSData *data = nil; __block NSHTTPURLResponse *resp = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[NSURLSession.sharedSession dataTaskWithRequest:rq
        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            data = d; resp = (NSHTTPURLResponse *)r;
            dispatch_semaphore_signal(sem);
        }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
    if (!data) { LOG(@"pak: server tidak menjawab"); return nil; }

    NSString *ts = [resp valueForHTTPHeaderField:@"X-Timestamp"];
    NSString *sg = [resp valueForHTTPHeaderField:@"X-Signature"];
    if (!ts.length || !sg.length || !lx_verify_sig(ts, data, sg)) {
        LOG(@"pak: tanda tangan respons tidak sah");
        return nil;
    }
    NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![j[@"valid"] boolValue]) {
        LOG(@"pak: server menolak (%@)", j[@"reason"]);
        return nil;
    }
    NSString *b64 = j[@"pak_key"];
    if (!b64.length) { LOG(@"pak: pak_key kosong"); return nil; }
    return lx_b64dec(b64);
}

static NSDictionary *lx_apply_inner(LXConfig *cfg) {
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
            // container bisa berganti UUID saat app target di-reinstall
            if (container.length && ![NSFileManager.defaultManager fileExistsAtPath:container]) {
                NSString *again = lx_container(t.bundle);
                if (again.length) container = again;
            }

            // Sumber payload: pak.enc tertanam (didekripsi kunci server), lalu
            // payloads/ sebagai cadangan manual. Tidak ada dump ke layar/log.
            NSData *payload = nil;
            NSString *bundled = [NSBundle.mainBundle.bundlePath
                                 stringByAppendingPathComponent:@"pak.enc"];
            NSData *enc = [NSData dataWithContentsOfFile:bundled];
            if (enc.length) {
                NSData *pk = lx_fetch_pak_key(lx_kc_get(kKeychainAcct));
                if (pk) {
                    payload = lx_decrypt_bundle_pak(enc, pk);
                    if (!payload) [log addObject:@"✕ dekripsi paket gagal"];
                } else {
                    [log addObject:@"✕ kunci paket tidak diperoleh"];
                }
            }
            if (!payload) {
                payload = [NSData dataWithContentsOfFile:
                           [[lx_ws() stringByAppendingPathComponent:@"payloads"]
                            stringByAppendingPathComponent:r.payload]];
            }
            if (!payload) { [log addObject:[NSString stringWithFormat:@"✕ payload hilang: %@", r.payload]]; fail++; continue; }

            if (r.sha256.length) {
                NSString *got = lx_sha256(payload);
                if (![got.lowercaseString isEqualToString:r.sha256.lowercaseString]) {
                    [log addObject:[NSString stringWithFormat:@"✕ sha256 mismatch: %@", r.rel.lastPathComponent]];
                    fail++; continue;
                }
            }

            NSString *dest = [container stringByAppendingPathComponent:r.rel];
            // extension per-path: minta untuk berkas tujuan dan direktorinya
            lx_grant([dest stringByDeletingLastPathComponent]);
            lx_grant(dest);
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
                j[dest] = @{ @"backup": bak, @"existed": @YES,
                             @"bundle": t.bundle, @"rel": r.rel };
            } else {
                [fm createDirectoryAtPath:[dest stringByDeletingLastPathComponent]
                       withIntermediateDirectories:YES attributes:nil error:NULL];
                j[dest] = @{ @"existed": @NO,
                             @"bundle": t.bundle, @"rel": r.rel };
            }
            lx_journal_save(j);

            NSError *err = nil;
            BOOL wrote = NO;
            // Tulis ke area milik loader dulu, verifikasi, baru pasang.
            // Menulis langsung dengan options:0 ke path game = truncate lebih dulu;
            // kalau byte ke-N ditolak sandbox, file asli game sudah terlanjur
            // kosong dan game menghapusnya -> paket "hilang". Ini yang terjadi
            // di build 5.x. Sekarang file asli tidak pernah dibuka untuk ditulis.
            NSString *stage = [[lx_ws() stringByAppendingPathComponent:@"stage"]
                               stringByAppendingPathComponent:r.rel.lastPathComponent];
            [fm createDirectoryAtPath:[stage stringByDeletingLastPathComponent]
                   withIntermediateDirectories:YES attributes:nil error:NULL];
            [fm removeItemAtPath:stage error:NULL];
            if ([payload writeToFile:stage options:NSDataWritingAtomic error:&err]) {
                // ukuran harus sama sebelum menimpa apa pun
                NSDictionary *attr = [fm attributesOfItemAtPath:stage error:NULL];
                BOOL sane = payload.length > 0;
                // .pak game jauh lebih besar dari satu halaman; payload kecil
                // yang dipasang ke path .pak justru membuat game menghapusnya.
                if ([r.rel.pathExtension.lowercaseString isEqualToString:@"pak"] && payload.length < 64 * 1024)
                    sane = NO;
                if (sane && attr[NSFileSize] && [attr[NSFileSize] unsignedLongLongValue] == payload.length) {
                    [fm removeItemAtPath:dest error:NULL];
                    wrote = [fm copyItemAtPath:stage toPath:dest error:&err];
                } else {
                    err = [NSError errorWithDomain:@"lx" code:2
                                          userInfo:@{NSLocalizedDescriptionKey: @"stage tidak utuh"}];
                }
            }
            lx_log_step(wrote ? 1 : 0, r.rel.lastPathComponent, err.localizedDescription);
            if (wrote) {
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

// Satu kegagalan di tengah loop (path aneh, daemon menolak, exception dari
// API private) tidak boleh mematikan app — dulu exception di sini = force close.
static NSDictionary *lx_apply(LXConfig *cfg) {
    @try {
        return lx_apply_inner(cfg);
    } @catch (NSException *e) {
        LOG(@"lx_apply exception: %@ %@", e.name, e.reason);
        return @{ @"log": @[ [NSString stringWithFormat:@"✕ inject dibatalkan: %@", e.reason ?: @"exception"],
                             @"PATCHED 0 · dilewati 0 · gagal 1" ],
                  @"ok": @0, @"fail": @1 };
    }
}

static NSDictionary *lx_restore(void) {
    NSMutableArray *log = [NSMutableArray array];
    NSMutableDictionary *j = lx_journal();
    NSFileManager *fm = NSFileManager.defaultManager;
    NSUInteger n = 0;

    // JANGAN panggil lx_container() di sini. Di iOS 27 query container
    // mengembalikan objek tanpa path; aktivasi ulang di jalur restore hanya
    // menambah peluang crash dan tidak diperlukan: handle extension dipegang
    // sampai proses berakhir (gSandboxHandles).
    NSMutableDictionary<NSString *, NSString *> *containers = [NSMutableDictionary dictionary];
    for (NSString *dest in j.allKeys) {
        NSString *bundle = j[dest][@"bundle"];
        if (!bundle.length || containers[bundle]) continue;
        containers[bundle] = @"";   // "" = pakai path yang tersimpan
    }

    for (NSString *dest in j.allKeys) {
        NSDictionary *e = j[dest];
        if (![e isKindOfClass:NSDictionary.class]) continue;

        // path tersimpan berisi UUID container lama — bisa berubah / tidak valid
        // lagi setelah app di-background. Bangun ulang dari container segar.
        NSString *bundle = e[@"bundle"];
        NSString *rel    = e[@"rel"];
        NSString *actual = dest;
        NSString *ownDocs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        BOOL foreignTarget = bundle.length && ![dest hasPrefix:ownDocs];

        if (bundle.length && rel.length) {
            NSString *c = containers[bundle];
            if (c.length) {
                actual = [c stringByAppendingPathComponent:rel];
            } else {
                // journal lama: dest berisi UUID container; tulis ulang ke root
                // yang sekarang terlihat, tanpa membuang nama berkasnya.
                NSString *suffix = rel;
                NSString *dirOfRel = [rel stringByDeletingLastPathComponent];
                for (NSString *base in @[ @"/private/var/mobile/Containers/Data/Application",
                                          @"/var/mobile/Containers/Data/Application" ]) {
                    NSArray *items = [NSFileManager.defaultManager contentsOfDirectoryAtPath:base error:NULL];
                    for (NSString *u in items) {
                        NSString *cand = [[base stringByAppendingPathComponent:u]
                                          stringByAppendingPathComponent:dirOfRel];
                        if ([NSFileManager.defaultManager fileExistsAtPath:
                             [cand stringByAppendingPathComponent:suffix.lastPathComponent]]) {
                            actual = [cand stringByAppendingPathComponent:suffix.lastPathComponent];
                            break;
                        }
                    }
                    if (![actual isEqual:dest]) break;
                }
            }
        }

        if (foreignTarget && !lx_restore_touch()) {
            [log addObject:[NSString stringWithFormat:@"⚠ lewati (mode aman): %@", rel.lastPathComponent]];
            continue;
        }
        // path tersimpan menunjuk container yang sudah tidak ada (app reinstall)
        if (foreignTarget && ![fm fileExistsAtPath:[actual stringByDeletingLastPathComponent]]) {
            [log addObject:[NSString stringWithFormat:@"⚠ container hilang: %@", rel.lastPathComponent]];
            continue;
        }

        lx_grant([actual stringByDeletingLastPathComponent]);
        lx_grant(actual);

        if ([e[@"existed"] boolValue]) {
            NSString *bak = e[@"backup"];
            if (bak && [fm fileExistsAtPath:bak]) {
                [fm removeItemAtPath:actual error:NULL];
                [[NSFileManager defaultManager] createDirectoryAtPath:[actual stringByDeletingLastPathComponent]
                                          withIntermediateDirectories:YES attributes:nil error:NULL];
                if ([fm copyItemAtPath:bak toPath:actual error:NULL]) {
                    [log addObject:[NSString stringWithFormat:@"↩ %@", actual.lastPathComponent]];
                    n++;
                } else {
                    [log addObject:[NSString stringWithFormat:@"✕ restore gagal %@ — %@",
                        actual.lastPathComponent, fm ? @"izin ditolak?" : @""]];
                }
            } else {
                [log addObject:[NSString stringWithFormat:@"⚠ backup hilang: %@", dest.lastPathComponent]];
            }
        } else {
            [fm removeItemAtPath:actual error:NULL];
            [log addObject:[NSString stringWithFormat:@"🗑 %@", actual.lastPathComponent]];
            n++;
        }
    }
    // journal hanya dihapus kalau SEMUA entri berhasil dipulihkan.
    // Kalau ada yang gagal, biarkan supaya bisa dicoba lagi.
    if (n >= j.count) {
        [fm removeItemAtPath:lx_journal_path() error:NULL];
        [log insertObject:[NSString stringWithFormat:@"RESTORED %lu file", (unsigned long)n] atIndex:0];
    } else {
        [log insertObject:[NSString stringWithFormat:@"RESTORED %lu dari %lu — sisa tetap di journal",
                          (unsigned long)n, (unsigned long)j.count] atIndex:0];
    }
    return @{ @"log": log, @"ok": @(n) };
}

static BOOL lx_is_patched(void) { return lx_journal().count > 0; }


// identitas CodeDirectory (yang dibaca containermanagerd untuk rute MHA)
#include <mach-o/dyld.h>
#include <sys/utsname.h>

static NSString *lx_signing_identifier(void) {
    NSString *bid = NSBundle.mainBundle.bundleIdentifier;
    // di iOS, SecTaskCopySigningIdentifier butuh entitlement; cukup laporkan
    // bundle id + nama executable sebagai bukti apa yang dipakai daemon.
    return [NSString stringWithFormat:@"%@ (exec %@)", bid ?: @"?",
            NSBundle.mainBundle.executablePath.lastPathComponent];
}


// ============================================================ runtime probe
// Dipanggil dari bootSequence: menulis loaderx_diag.txt supaya user bisa
// mengirim balik keadaan nyata di perangkatnya (tanpa Xcode / crash log).
static NSString *lx_diag_string(void) {
    NSMutableString *o = [NSMutableString string];
    UIDevice *d = UIDevice.currentDevice;
    [o appendFormat:@"ios            %@ %@\n", d.systemName, d.systemVersion];
    [o appendFormat:@"model          %@\n", d.model];
    [o appendFormat:@"build          %@ v%@ (%@)\n", NSBundle.mainBundle.bundleIdentifier,
        [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"],
        [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleVersion"]];
    [o appendFormat:@"signing-id     %@\n", lx_signing_identifier()];

    lx_mcm_api *m = lx_mcm();
    [o appendFormat:@"mcm            %@\n", m ? @"ready" : @"MISSING"];
    if (m) {
        [o appendFormat:@"mcm symbols    class=%d ids=%d groupids=%d flags=%d part=%d partdomain=%d token=%d activate=%d consume=%d\n",
            m->q_class != NULL, m->q_ident != NULL, m->q_group_ident != NULL, m->q_flags != NULL,
            m->q_part != NULL, m->q_part_domain != NULL, m->o_token != NULL,
            m->o_activate != NULL, m->sbx_consume != NULL];
    }

    NSString *own = lx_own_group_id();
    [o appendFormat:@"app group      %@\n", own ?: @"none"];

    // catat hasil mentah tiap rute, satu kali, tanpa mengulang kerja boot
    LXConfig *cfg = lx_load_config();
    for (LXTarget *t in cfg.targets) {
        [o appendFormat:@"\ntarget         %@\n", t.bundle];
        [o appendFormat:@"  mha-0x900000000  %@\n",
            lx_mha_activate(t.bundle, 0x900000000ULL) ?: @"nil"];
        int64_t h = lx_bad_query(@"/private/var/mobile/Containers/Data/Application", 13,
                                 @"systemgroup.com.apple.mobilegestaltcache", 0x0000008000000000ULL);
        [o appendFormat:@"  bad_query-dir    handle=%lld (>=0 berarti token didapat)\n", (long long)h];
        if (h >= 0) {
            lx_hold_handle(h);
            NSArray *items = [NSFileManager.defaultManager
                              contentsOfDirectoryAtPath:@"/private/var/mobile/Containers/Data/Application"
                                                   error:NULL];
            [o appendFormat:@"  dir listing      %lu entri\n", (unsigned long)items.count];
        }
        NSString *c = lx_container(t.bundle);
        [o appendFormat:@"  container        %@\n", c ?: @"nil"];
        if (c.length) {
            [o appendFormat:@"  writable         %d\n",
                [NSFileManager.defaultManager isWritableFileAtPath:c]];
        }
    }
    [o appendFormat:@"\njournal        %lu entri\n", (unsigned long)lx_journal().count];
    return o;
}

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

// ============================================================ UI (referensi HEXSA)
static UIColor *cGold(void)    { return [UIColor colorWithRed:0.831 green:0.686 blue:0.216 alpha:1]; } // D4AF37
static UIColor *cGoldBrd(void) { return [UIColor colorWithRed:0.788 green:0.635 blue:0.153 alpha:1]; } // C9A227
static UIColor *cGoldHi(void)  { return [UIColor colorWithRed:0.910 green:0.773 blue:0.278 alpha:1]; } // E8C547
static UIColor *cGoldLo(void)  { return [UIColor colorWithRed:0.722 green:0.569 blue:0.180 alpha:1]; } // B8912E
static UIColor *cInk(void)     { return [UIColor colorWithRed:0.039 green:0.039 blue:0.039 alpha:1]; } // 0A0A0A
static UIColor *cPanel(void)   { return [UIColor colorWithRed:0.078 green:0.078 blue:0.078 alpha:1]; } // 141414
static UIColor *cGray(void)    { return [UIColor colorWithRed:0.604 green:0.604 blue:0.604 alpha:1]; } // 9A9A9A
static UIColor *cDim(void)     { return [UIColor colorWithRed:0.467 green:0.467 blue:0.467 alpha:1]; } // 777
static UIColor *cGreen(void)   { return [UIColor colorWithRed:0.239 green:0.863 blue:0.518 alpha:1]; } // 3DDC84
static UIColor *cRed(void)     { return [UIColor colorWithRed:0.94 green:0.33 blue:0.33 alpha:1]; }
static UIColor *cLine(void)    { return [UIColor colorWithRed:0.20 green:0.20 blue:0.20 alpha:1]; }   // #333

// hexagon pattern halus untuk latar
static UIView *lx_hex_backdrop(void) {
    UIView *v = [UIView new];
    v.backgroundColor = cInk();
    CAShapeLayer *ln = [CAShapeLayer layer];
    UIBezierPath *p = [UIBezierPath bezierPath];
    CGFloat s = 26, w = 1.5;
    CGFloat hh = s * sqrt(3.0) / 2.0;
    for (CGFloat y = -20; y < 900; y += hh * 2) {
        int row = (int)((y + 20) / (hh * 2));
        for (CGFloat x = -20 + (row % 2 ? s * 1.5 : 0); x < 460; x += s * 3) {
            CGPoint c = CGPointMake(x, y);
            [p moveToPoint:CGPointMake(c.x - s, c.y)];
            [p addLineToPoint:CGPointMake(c.x - s / 2, c.y - hh)];
            [p addLineToPoint:CGPointMake(c.x + s / 2, c.y - hh)];
            [p addLineToPoint:CGPointMake(c.x + s, c.y)];
            [p addLineToPoint:CGPointMake(c.x + s / 2, c.y + hh)];
            [p addLineToPoint:CGPointMake(c.x - s / 2, c.y + hh)];
            [p closePath];
        }
    }
    ln.path = p.CGPath;
    ln.strokeColor = [UIColor colorWithRed:0.831 green:0.686 blue:0.216 alpha:0.06].CGColor;
    ln.fillColor = UIColor.clearColor.CGColor;
    ln.lineWidth = w;
    [v.layer addSublayer:ln];
    return v;
}

@interface LXGoldButton : UIControl
@property (nonatomic, strong) UILabel *title;
@property (nonatomic, strong) CAGradientLayer *grad;
@property (nonatomic, assign) BOOL outline;
@end

@implementation LXGoldButton
- (instancetype)initWithTitle:(NSString *)t outline:(BOOL)outline {
    if ((self = [super init])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        _outline = outline;
        self.layer.cornerRadius = 10;
        self.layer.borderWidth = 1;
        self.layer.borderColor = cGoldBrd().CGColor;

        if (!outline) {
            _grad = [CAGradientLayer layer];
            _grad.colors = @[(id)cGoldHi().CGColor, (id)cGoldLo().CGColor];
            _grad.startPoint = CGPointMake(0, 0);
            _grad.endPoint = CGPointMake(0, 1);
            _grad.cornerRadius = 10;
            [self.layer insertSublayer:_grad atIndex:0];
            self.backgroundColor = UIColor.clearColor;
        } else {
            self.backgroundColor = cPanel();
        }

        _title = [UILabel new];
        _title.translatesAutoresizingMaskIntoConstraints = NO;
        _title.text = t;
        _title.textAlignment = NSTextAlignmentCenter;
        _title.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
        _title.textColor = outline ? cGold() : [UIColor colorWithRed:0.10 green:0.10 blue:0.10 alpha:1];
        _title.adjustsFontSizeToFitWidth = YES;
        _title.minimumScaleFactor = 0.8;
        [self addSubview:_title];
        [NSLayoutConstraint activateConstraints:@[
            [_title.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [_title.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_title.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.leadingAnchor constant:12],
        ]];
    }
    return self;
}
- (void)layoutSubviews { [super layoutSubviews]; _grad.frame = self.bounds; _grad.cornerRadius = 10; }
- (void)setHighlighted:(BOOL)h { [super setHighlighted:h]; self.alpha = h ? 0.7 : 1.0; }
- (void)setEnabled:(BOOL)e { [super setEnabled:e]; self.alpha = e ? 1.0 : 0.45; }
@end

@interface LXVC : UIViewController <UITextFieldDelegate>
@end

@implementation LXVC {
    UIScrollView *_scroll;
    UIView *_content;
    UIImageView *_logo;
    UILabel *_brand, *_brand2;
    UIView *_livePill;
    UILabel *_liveLbl;

    UIView *_keyCard;
    UITextField *_keyField;
    LXGoldButton *_verifyBtn;
    UILabel *_stStatus, *_stStatusV, *_stDur, *_stDurV, *_stHwid, *_stHwidV, *_stSrv, *_stSrvV;

    UIView *_gameCard;
    UILabel *_gameName;
    UILabel *_keyHdr, *_keyLab;
    LXGoldButton *_startBtn, *_resetBtn;

    UILabel *_injLbl, *_injVal;
    UIView *_progTrack, *_progFill;
    UITextView *_console;
    UILabel *_footer;

    LXConfig *_cfg;
    NSMutableArray<NSString *> *_lines;
    BOOL _busy, _licensed;
    UIColor *_lastFillColor;
    CGFloat _lastPct;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = cInk();
    _lines = [NSMutableArray array];

    [self.view addSubview:lx_hex_backdrop()];
    for (UIView *v in self.view.subviews) {
        v.translatesAutoresizingMaskIntoConstraints = NO;
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:self.view.topAnchor],
            [v.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
            [v.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
            [v.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor]]];
    }

    _scroll = [UIScrollView new];
    _scroll.translatesAutoresizingMaskIntoConstraints = NO;
    _scroll.alwaysBounceVertical = YES;
    _scroll.showsVerticalScrollIndicator = NO;
    [self.view addSubview:_scroll];
    _content = [UIView new];
    _content.translatesAutoresizingMaskIntoConstraints = NO;
    [_scroll addSubview:_content];

    // ---- logo + brand
    _logo = [[UIImageView alloc] initWithImage:[UIImage imageNamed:@"AppIcon60x60@3x"]];
    _logo.translatesAutoresizingMaskIntoConstraints = NO;
    _logo.contentMode = UIViewContentModeScaleAspectFit;
    _logo.layer.cornerRadius = 22;
    _logo.layer.masksToBounds = YES;
    [_content addSubview:_logo];

    _brand = [UILabel new];
    _brand.translatesAutoresizingMaskIntoConstraints = NO;
    _brand.attributedText = [self spaced:@"HEXSA" size:26 weight:UIFontWeightBlack kern:3.0 color:cGold()];
    _brand.textAlignment = NSTextAlignmentCenter;
    [_content addSubview:_brand];

    _brand2 = [UILabel new];
    _brand2.translatesAutoresizingMaskIntoConstraints = NO;
    _brand2.attributedText = [self spaced:@"INJECTOR" size:17 weight:UIFontWeightHeavy kern:5.0 color:cGold()];
    _brand2.textAlignment = NSTextAlignmentCenter;
    [_content addSubview:_brand2];

    // ---- live build pill
    _livePill = [UIView new];
    _livePill.translatesAutoresizingMaskIntoConstraints = NO;
    _livePill.backgroundColor = [UIColor colorWithRed:0.10 green:0.10 blue:0.10 alpha:1];
    _livePill.layer.cornerRadius = 11;
    _livePill.layer.borderWidth = 1;
    _livePill.layer.borderColor = cGoldBrd().CGColor;
    [_content addSubview:_livePill];

    UIView *dot = [UIView new];
    dot.translatesAutoresizingMaskIntoConstraints = NO;
    dot.backgroundColor = cGreen();
    dot.layer.cornerRadius = 3;
    [_livePill addSubview:dot];

    _liveLbl = [UILabel new];
    _liveLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _liveLbl.text = @"LIVE BUILD v4.0";
    _liveLbl.font = [UIFont systemFontOfSize:10 weight:UIFontWeightSemibold];
    _liveLbl.textColor = [UIColor whiteColor];
    [_livePill addSubview:_liveLbl];

    [NSLayoutConstraint activateConstraints:@[
        [dot.leadingAnchor constraintEqualToAnchor:_livePill.leadingAnchor constant:9],
        [dot.centerYAnchor constraintEqualToAnchor:_livePill.centerYAnchor],
        [dot.widthAnchor constraintEqualToConstant:6],
        [dot.heightAnchor constraintEqualToConstant:6],
        [_liveLbl.leadingAnchor constraintEqualToAnchor:dot.trailingAnchor constant:6],
        [_liveLbl.trailingAnchor constraintEqualToAnchor:_livePill.trailingAnchor constant:-9],
        [_liveLbl.centerYAnchor constraintEqualToAnchor:_livePill.centerYAnchor],
        [_livePill.heightAnchor constraintEqualToConstant:22],
    ]];

    // ---- license card
    _keyCard = [self card];
    [_content addSubview:_keyCard];

    _keyHdr = [UILabel new];
    _keyHdr.translatesAutoresizingMaskIntoConstraints = NO;
    _keyHdr.attributedText = [self spaced:@"LICENSE KEY SYSTEM" size:12 weight:UIFontWeightBold kern:1.2 color:cGold()];
    _keyHdr.textAlignment = NSTextAlignmentCenter;
    [_keyCard addSubview:_keyHdr];

    UILabel *keyLab = [self label:@"ENTER LICENSE KEY" size:9 color:cGray() weight:UIFontWeightSemibold];
    keyLab.attributedText = [self spaced:@"ENTER LICENSE KEY" size:9 weight:UIFontWeightSemibold kern:0.8 color:cGray()];
    _keyLab = keyLab;
    [_keyCard addSubview:keyLab];

    _keyField = [UITextField new];
    _keyField.translatesAutoresizingMaskIntoConstraints = NO;
    _keyField.placeholder = @"****-****-****-****";
    _keyField.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightMedium];
    _keyField.textColor = [UIColor whiteColor];
    _keyField.backgroundColor = cInk();
    _keyField.layer.cornerRadius = 6;
    _keyField.layer.borderWidth = 1;
    _keyField.layer.borderColor = cLine().CGColor;
    _keyField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    _keyField.autocorrectionType = UITextAutocorrectionTypeNo;
    _keyField.spellCheckingType = UITextSpellCheckingTypeNo;
    _keyField.delegate = self;
    _keyField.returnKeyType = UIReturnKeyGo;
    _keyField.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 10, 1)];
    _keyField.leftViewMode = UITextFieldViewModeAlways;
    [_keyCard addSubview:_keyField];

    _verifyBtn = [[LXGoldButton alloc] initWithTitle:@"VERIFY KEY" outline:NO];
    [_verifyBtn addTarget:self action:@selector(doActivate) forControlEvents:UIControlEventTouchUpInside];
    [_keyCard addSubview:_verifyBtn];

    // status rows
    _stStatus = [self label:@"STATUS" size:10 color:cGray() weight:UIFontWeightRegular];
    _stStatusV = [self label:@"—" size:10 color:cDim() weight:UIFontWeightSemibold];
    _stDur    = [self label:@"DURATION REMAINING" size:10 color:cGray() weight:UIFontWeightRegular];
    _stDurV   = [self label:@"—" size:10 color:[UIColor whiteColor] weight:UIFontWeightSemibold];
    _stHwid   = [self label:@"HWID" size:10 color:cGray() weight:UIFontWeightRegular];
    _stHwidV  = [self label:@"—" size:10 color:cDim() weight:UIFontWeightSemibold];
    _stSrv    = [self label:@"SERVER" size:10 color:cGray() weight:UIFontWeightRegular];
    _stSrvV   = [self label:@"—" size:10 color:cDim() weight:UIFontWeightSemibold];
    for (UILabel *l in @[_stStatus,_stStatusV,_stDur,_stDurV,_stHwid,_stHwidV,_stSrv,_stSrvV]) [_keyCard addSubview:l];
    _stStatusV.textAlignment = NSTextAlignmentRight;
    _stDurV.textAlignment = NSTextAlignmentRight;
    _stSrvV.textAlignment = NSTextAlignmentRight;

    // ---- game card
    _gameCard = [self card];
    [_content addSubview:_gameCard];

    UIView *thumb = [UIView new];
    thumb.translatesAutoresizingMaskIntoConstraints = NO;
    thumb.backgroundColor = [UIColor colorWithRed:0.14 green:0.12 blue:0.08 alpha:1];
    thumb.layer.cornerRadius = 17;
    thumb.layer.borderWidth = 1;
    thumb.layer.borderColor = cGoldBrd().CGColor;
    [_gameCard addSubview:thumb];

    UIImageView *thumbIcon = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"scope"]];
    thumbIcon.translatesAutoresizingMaskIntoConstraints = NO;
    thumbIcon.tintColor = cGold();
    thumbIcon.contentMode = UIViewContentModeScaleAspectFit;
    [thumb addSubview:thumbIcon];

    _gameName = [UILabel new];
    _gameName.translatesAutoresizingMaskIntoConstraints = NO;
    _gameName.text = @"DELTA FORCE MOBILE";
    _gameName.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    _gameName.textColor = [UIColor whiteColor];
    [_gameCard addSubview:_gameName];

    UILabel *chev = [UILabel new];
    chev.translatesAutoresizingMaskIntoConstraints = NO;
    chev.text = @"›";
    chev.font = [UIFont systemFontOfSize:22 weight:UIFontWeightBold];
    chev.textColor = cGold();
    [_gameCard addSubview:chev];

    [NSLayoutConstraint activateConstraints:@[
        [thumb.leadingAnchor constraintEqualToAnchor:_gameCard.leadingAnchor constant:12],
        [thumb.centerYAnchor constraintEqualToAnchor:_gameCard.centerYAnchor],
        [thumb.widthAnchor constraintEqualToConstant:34],
        [thumb.heightAnchor constraintEqualToConstant:34],
        [thumbIcon.centerXAnchor constraintEqualToAnchor:thumb.centerXAnchor],
        [thumbIcon.centerYAnchor constraintEqualToAnchor:thumb.centerYAnchor],
        [thumbIcon.widthAnchor constraintEqualToConstant:20],
        [thumbIcon.heightAnchor constraintEqualToConstant:20],
        [_gameName.leadingAnchor constraintEqualToAnchor:thumb.trailingAnchor constant:10],
        [_gameName.centerYAnchor constraintEqualToAnchor:_gameCard.centerYAnchor],
        [chev.trailingAnchor constraintEqualToAnchor:_gameCard.trailingAnchor constant:-12],
        [chev.centerYAnchor constraintEqualToAnchor:_gameCard.centerYAnchor],
        [_gameCard.heightAnchor constraintEqualToConstant:58],
    ]];

    // ---- action buttons
    _startBtn = [[LXGoldButton alloc] initWithTitle:@"⚡  START INJECTOR" outline:NO];
    [_startBtn addTarget:self action:@selector(doApply) forControlEvents:UIControlEventTouchUpInside];
    [_content addSubview:_startBtn];

    _resetBtn = [[LXGoldButton alloc] initWithTitle:@"⟳  RESET" outline:YES];
    [_resetBtn addTarget:self action:@selector(doRestore) forControlEvents:UIControlEventTouchUpInside];
    [_content addSubview:_resetBtn];

    // ---- injection status + progress
    _injLbl = [self label:@"INJECTION STATUS" size:10 color:cGray() weight:UIFontWeightRegular];
    _injVal = [self label:@"IDLE" size:10 color:[UIColor whiteColor] weight:UIFontWeightSemibold];
    _injVal.textAlignment = NSTextAlignmentRight;
    [_content addSubview:_injLbl];
    [_content addSubview:_injVal];

    _progTrack = [UIView new];
    _progTrack.translatesAutoresizingMaskIntoConstraints = NO;
    _progTrack.backgroundColor = [UIColor colorWithRed:0.10 green:0.10 blue:0.10 alpha:1];
    _progTrack.layer.cornerRadius = 4;
    _progTrack.layer.borderWidth = 1;
    _progTrack.layer.borderColor = cGoldBrd().CGColor;
    [_content addSubview:_progTrack];

    _progFill = [UIView new];
    _progFill.translatesAutoresizingMaskIntoConstraints = NO;
    _progFill.backgroundColor = cGold();
    _progFill.layer.cornerRadius = 4;
    [_progTrack addSubview:_progFill];

    // ---- console
    _console = [UITextView new];
    _console.translatesAutoresizingMaskIntoConstraints = NO;
    _console.backgroundColor = cInk();
    _console.textColor = cGreen();
    _console.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightRegular];
    _console.editable = NO;
    _console.layer.cornerRadius = 8;
    _console.layer.borderWidth = 1;
    _console.layer.borderColor = cLine().CGColor;
    _console.textContainerInset = UIEdgeInsetsMake(8, 8, 8, 8);
    [_content addSubview:_console];

    // ---- footer
    _footer = [UILabel new];
    _footer.translatesAutoresizingMaskIntoConstraints = NO;
    _footer.numberOfLines = 1;
    _footer.textAlignment = NSTextAlignmentCenter;
    _footer.font = [UIFont systemFontOfSize:9 weight:UIFontWeightMedium];
    _footer.textColor = cGray();
    _footer.text = @"SUPPORT: @HEXSA_SUPPORT   ·   VERIFIED SECURE BY HEXSA";
    [_content addSubview:_footer];

    [self layoutAll];
    [self reloadCfg];
}

- (NSAttributedString *)spaced:(NSString *)t size:(CGFloat)s weight:(UIFontWeight)w kern:(CGFloat)k color:(UIColor *)c {
    NSMutableAttributedString *a = [[NSMutableAttributedString alloc] initWithString:t];
    [a addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:s weight:w] range:NSMakeRange(0, a.length)];
    [a addAttribute:NSKernAttributeName value:@(k) range:NSMakeRange(0, a.length)];
    [a addAttribute:NSForegroundColorAttributeName value:c range:NSMakeRange(0, a.length)];
    return a;
}
- (UILabel *)label:(NSString *)t size:(CGFloat)s color:(UIColor *)c weight:(UIFontWeight)w {
    UILabel *l = [UILabel new];
    l.translatesAutoresizingMaskIntoConstraints = NO;
    l.text = t;
    l.font = [UIFont systemFontOfSize:s weight:w];
    l.textColor = c;
    return l;
}
- (UIView *)card {
    UIView *v = [UIView new];
    v.translatesAutoresizingMaskIntoConstraints = NO;
    v.backgroundColor = cPanel();
    v.layer.cornerRadius = 10;
    v.layer.borderWidth = 1;
    v.layer.borderColor = cGoldBrd().CGColor;
    return v;
}

- (void)layoutAll {
    UILayoutGuide *g = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_scroll.topAnchor constraintEqualToAnchor:g.topAnchor],
        [_scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [_scroll.bottomAnchor constraintEqualToAnchor:g.bottomAnchor],

        [_content.topAnchor constraintEqualToAnchor:_scroll.topAnchor],
        [_content.leadingAnchor constraintEqualToAnchor:_scroll.leadingAnchor],
        [_content.trailingAnchor constraintEqualToAnchor:_scroll.trailingAnchor],
        [_content.bottomAnchor constraintEqualToAnchor:_scroll.bottomAnchor],
        [_content.widthAnchor constraintEqualToAnchor:_scroll.widthAnchor],

        [_logo.topAnchor constraintEqualToAnchor:_content.topAnchor constant:10],
        [_logo.centerXAnchor constraintEqualToAnchor:_content.centerXAnchor],
        [_logo.widthAnchor constraintEqualToConstant:62],
        [_logo.heightAnchor constraintEqualToConstant:62],

        [_brand.topAnchor constraintEqualToAnchor:_logo.bottomAnchor constant:4],
        [_brand.centerXAnchor constraintEqualToAnchor:_content.centerXAnchor],
        [_brand2.topAnchor constraintEqualToAnchor:_brand.bottomAnchor constant:-2],
        [_brand2.centerXAnchor constraintEqualToAnchor:_content.centerXAnchor],

        [_livePill.topAnchor constraintEqualToAnchor:_brand2.bottomAnchor constant:8],
        [_livePill.centerXAnchor constraintEqualToAnchor:_content.centerXAnchor],

        [_keyCard.topAnchor constraintEqualToAnchor:_livePill.bottomAnchor constant:12],
        [_keyCard.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_keyCard.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],

        [_gameCard.topAnchor constraintEqualToAnchor:_keyCard.bottomAnchor constant:10],
        [_gameCard.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_gameCard.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],

        [_startBtn.topAnchor constraintEqualToAnchor:_gameCard.bottomAnchor constant:12],
        [_startBtn.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_startBtn.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_startBtn.heightAnchor constraintEqualToConstant:50],

        [_resetBtn.topAnchor constraintEqualToAnchor:_startBtn.bottomAnchor constant:8],
        [_resetBtn.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_resetBtn.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_resetBtn.heightAnchor constraintEqualToConstant:44],

        [_injLbl.topAnchor constraintEqualToAnchor:_resetBtn.bottomAnchor constant:12],
        [_injLbl.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_injVal.centerYAnchor constraintEqualToAnchor:_injLbl.centerYAnchor],
        [_injVal.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],

        [_progTrack.topAnchor constraintEqualToAnchor:_injLbl.bottomAnchor constant:5],
        [_progTrack.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_progTrack.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_progTrack.heightAnchor constraintEqualToConstant:8],

        [_progFill.leadingAnchor constraintEqualToAnchor:_progTrack.leadingAnchor],
        [_progFill.topAnchor constraintEqualToAnchor:_progTrack.topAnchor],
        [_progFill.bottomAnchor constraintEqualToAnchor:_progTrack.bottomAnchor],
        [_progFill.widthAnchor constraintEqualToAnchor:_progTrack.widthAnchor multiplier:0.0],

        [_console.topAnchor constraintEqualToAnchor:_progTrack.bottomAnchor constant:10],
        [_console.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_console.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_console.heightAnchor constraintEqualToConstant:120],

        [_footer.topAnchor constraintEqualToAnchor:_console.bottomAnchor constant:8],
        [_footer.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_footer.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_footer.bottomAnchor constraintEqualToAnchor:_content.bottomAnchor constant:-14],
    ]];
    [self layoutKeyCard];
}

- (void)layoutKeyCard {
    UIView *c = _keyCard;
    UILabel *keyHdr = _keyHdr;
    UITextField *kf = _keyField;
    LXGoldButton *vb = _verifyBtn;

    [NSLayoutConstraint activateConstraints:@[
        [keyHdr.topAnchor constraintEqualToAnchor:c.topAnchor constant:10],
        [keyHdr.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [keyHdr.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],

        [_keyLab.topAnchor constraintEqualToAnchor:_keyHdr.bottomAnchor constant:10],
        [_keyLab.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],

        [kf.topAnchor constraintEqualToAnchor:_keyLab.bottomAnchor constant:4],
        [kf.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [kf.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],
        [kf.heightAnchor constraintEqualToConstant:40],

        [vb.topAnchor constraintEqualToAnchor:kf.bottomAnchor constant:8],
        [vb.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [vb.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],
        [vb.heightAnchor constraintEqualToConstant:42],

        [_stStatus.topAnchor constraintEqualToAnchor:vb.bottomAnchor constant:10],
        [_stStatus.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [_stStatusV.centerYAnchor constraintEqualToAnchor:_stStatus.centerYAnchor],
        [_stStatusV.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],

        [_stDur.topAnchor constraintEqualToAnchor:_stStatus.bottomAnchor constant:5],
        [_stDur.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [_stDurV.centerYAnchor constraintEqualToAnchor:_stDur.centerYAnchor],
        [_stDurV.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],

        [_stHwid.topAnchor constraintEqualToAnchor:_stDur.bottomAnchor constant:5],
        [_stHwid.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [_stHwidV.centerYAnchor constraintEqualToAnchor:_stHwid.centerYAnchor],
        [_stHwidV.trailingAnchor constraintEqualToAnchor:c.centerXAnchor constant:0],

        [_stSrv.topAnchor constraintEqualToAnchor:_stHwid.topAnchor],
        [_stSrv.leadingAnchor constraintEqualToAnchor:c.centerXAnchor constant:8],
        [_stSrvV.centerYAnchor constraintEqualToAnchor:_stSrv.centerYAnchor],
        [_stSrvV.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],

        [_stHwid.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-12],
    ]];
}

// ---- heartbeat ringan saat app kembali aktif
static void lx_heartbeat_async(NSString *key, void (^done)(BOOL ok, NSString *reason)) {
    if (!key.length) { if (done) done(NO, @"no key"); return; }
    NSURL *u = [NSURL URLWithString:[kLicenseURL stringByAppendingString:@"/api/heartbeat"]];
    NSMutableURLRequest *rq = [NSMutableURLRequest requestWithURL:u];
    rq.HTTPMethod = @"POST";
    rq.timeoutInterval = 15;
    [rq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{ @"key": key, @"device_id": lx_device_id() };
    rq.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];

    [[NSURLSession.sharedSession dataTaskWithRequest:rq
        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            if (e || !d) { if (done) done(YES, @"network"); return; }   // offline != dicabut
            NSHTTPURLResponse *hr = (NSHTTPURLResponse *)r;
            NSString *ts = [hr valueForHTTPHeaderField:@"X-Timestamp"];
            NSString *sig = [hr valueForHTTPHeaderField:@"X-Signature"];
            if (!ts.length || !sig.length || !lx_verify_sig(ts, d, sig)) {
                if (done) done(NO, @"tampered"); return;
            }
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL];
            if ([j[@"valid"] boolValue]) { if (done) done(YES, @"ok"); return; }
            if (done) done(NO, j[@"reason"] ?: @"invalid");
        }] resume];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    static BOOL ran = NO;
    if (!ran) {
        ran = YES;
        [self bootSequence];
    }
    [self heartbeatTick];
}

- (void)heartbeatTick {
    NSString *k = lx_kc_get(kKeychainAcct);
    if (!k.length) return;
    lx_heartbeat_async(k, ^(BOOL ok, NSString *reason) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (ok) {
                if ([reason isEqualToString:@"ok"]) {
                    lx_grace_stamp();
                    _stSrvV.text = @"ONLINE";
                    _stSrvV.textColor = cGreen();
                }
                return;
            }
            // dicabut / expired / respons tidak sah
            [self log:[NSString stringWithFormat:@"heartbeat: %@", reason]];
            self->_licensed = NO;
            lx_kc_set(kKeychainAcct, nil);
            lx_grace_clear();
            [self showStatus:@"LICENSE REVOKED" color:cRed()];
            [self setProgress:0.0 text:@"NOT LICENSED"];
            if (lx_journal().count) {
                [self log:@"mengembalikan file asli…"];
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    NSDictionary *res = lx_restore();
                    for (NSString *l in res[@"log"]) [self log:l];
                });
            }
        });
    });
}

- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }
- (BOOL)textFieldShouldReturn:(UITextField *)tf { [self doActivate]; return YES; }

- (void)reloadCfg {
    _cfg = lx_load_config();
    if (_cfg.targets.count) {
        LXTarget *t = _cfg.targets.firstObject;
        _gameName.text = t.display;
    }
    [self setProgress:0 text:@"IDLE"];
}

- (void)setProgress:(CGFloat)p text:(NSString *)txt {
    _lastPct = p;
    for (NSLayoutConstraint *c in _progTrack.constraints) {
        if (c.firstItem == _progFill && c.firstAttribute == NSLayoutAttributeWidth) {
            c.active = NO;
        }
    }
    [_progTrack addConstraint:[_progFill.widthAnchor constraintEqualToAnchor:_progTrack.widthAnchor
                                                               multiplier:MAX(0.001, p)]];
    _injVal.text = txt ?: [NSString stringWithFormat:@"%.0f%%", p * 100];
    _progFill.backgroundColor = p >= 1.0 ? cGold() : cGoldLo();
}

- (void)log:(NSString *)s {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSDateFormatter *f = [NSDateFormatter new];
        f.dateFormat = @"HH:mm";
        NSString *line = [NSString stringWithFormat:@"[%@] %@",
                          [f stringFromDate:[NSDate date]], s];
        [self->_lines addObject:line];
        if (self->_lines.count > 400) [self->_lines removeObjectAtIndex:0];
        self->_console.text = [self->_lines componentsJoinedByString:@"\n"];
        [self->_console scrollRangeToVisible:NSMakeRange(self->_console.text.length, 0)];
    });
}

- (void)bootSequence {
    [self log:@"initializing LoaderX engine"];
    void *cmlib = lx_cm_lib();
    [self log:cmlib ? @"containermanager: OK" : @"containermanager: FAILED"];
    [self log:[NSString stringWithFormat:@"%@ · %@", UIDevice.currentDevice.systemName,
               UIDevice.currentDevice.systemVersion]];
    lx_set_restore_touch(NO);   // reset = mode aman (tidak menyentuh container lain)

    // probe rute dan tulis hasilnya. Dijalankan di background supaya boot
    // tidak terasa macet (query ke daemon bisa lambat saat pertama kali).
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *diag = nil;
        @try {
            diag = lx_diag_string();
        } @catch (NSException *e) {
            diag = [NSString stringWithFormat:@"diag exception: %@ %@", e.name, e.reason];
        }
        NSString *path = [lx_ws() stringByAppendingPathComponent:@"loaderx_diag.txt"];
        [diag writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        LOG(@"diag -> %@", path);

        NSString *container = nil;
        LXConfig *cfg = lx_load_config();
        if (cfg.targets.count) {
            LXTarget *t = cfg.targets.firstObject;
            @try { container = lx_container(t.bundle); } @catch (NSException *e) { container = nil; }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (container.length) {
                [self log:[NSString stringWithFormat:@"akses container: %@", container.lastPathComponent]];
            } else {
                [self log:@"akses container: BELUM ADA — lihat LoaderX/loaderx_diag.txt"];
            }
        });
    });
    NSDictionary *j = lx_journal();
    if (j.count) {
        [self log:[NSString stringWithFormat:@"journal: %lu file menunggu reset",
                   (unsigned long)j.count]];
        [self setProgress:0 text:@"PERLU RESET"];
    }
    _stSrvV.text = cmlib ? @"ONLINE" : @"LIMITED";
    _stSrvV.textColor = cmlib ? cGreen() : cRed();
    NSString *saved = lx_kc_get(kKeychainAcct);
    if (saved.length) { _keyField.text = saved; [self verifyKey:saved]; }
    else [self log:@"masukkan license key"];
}

- (void)showStatus:(NSString *)status color:(UIColor *)col {
    _stStatusV.text = status;
    _stStatusV.textColor = col;
}

- (void)doActivate {
    NSString *k = [_keyField.text stringByTrimmingCharactersInSet:
                   NSCharacterSet.whitespaceAndNewlineCharacterSet].uppercaseString;
    if (!k.length) { [self showStatus:@"MASUKKAN KEY" color:cRed()]; return; }
    [self showStatus:@"MEMERIKSA…" color:cGold()];
    [_verifyBtn setEnabled:NO];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *info = nil; NSString *msg = nil;
        LXLicenseState st = lx_validate(k, &info, &msg);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self->_verifyBtn setEnabled:YES];
            if (st == LXLicenseValid) {
                lx_kc_set(kKeychainAcct, k);
                lx_grace_stamp();
                self->_licensed = YES;
                [self showStatus:@"ACTIVE / VERIFIED" color:cGreen()];
                self->_stHwidV.text = @"LOCKED (OK)";
                self->_stHwidV.textColor = cGreen();
                [self log:@"license verified"];
                [self log:@"HWID locked to this device"];
                [self updateDuration:info[@"expires_at"]];
                [self setProgress:1.0 text:@"READY TO INJECT (100%)"];
                UIImpactFeedbackGenerator *h = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleHeavy];
                [h impactOccurred];
            } else {
                self->_licensed = NO;
                [self showStatus:(msg ?: @"INVALID") color:cRed()];
                self->_stHwidV.text = @"UNLOCKED";
                self->_stHwidV.textColor = cRed();
                [self log:[NSString stringWithFormat:@"license ditolak: %@", msg ?: @"?"]];
                [self setProgress:0 text:@"NOT LICENSED"];
            }
        });
    });
}

- (void)verifyKey:(NSString *)k {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *info = nil; NSString *msg = nil;
        LXLicenseState st = lx_validate(k, &info, &msg);

        // offline tapi masih dalam grace → anggap valid
        if (st == LXLicenseNetwork && lx_grace_ok()) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self->_licensed = YES;
                [self showStatus:@"OFFLINE (GRACE)" color:cGold()];
                self->_stHwidV.text = @"LOCKED (OK)";
                self->_stHwidV.textColor = cGreen();
                [self setProgress:1.0 text:@"READY TO INJECT (100%)"];
                [self log:@"offline — masih dalam masa tenggang 48 jam"];
            });
            return;
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            if (st == LXLicenseValid) {
                lx_grace_stamp();
                self->_licensed = YES;
                [self showStatus:@"ACTIVE / VERIFIED" color:cGreen()];
                self->_stHwidV.text = @"LOCKED (OK)";
                self->_stHwidV.textColor = cGreen();
                [self updateDuration:info[@"expires_at"]];
                [self setProgress:1.0 text:@"READY TO INJECT (100%)"];
                [self log:@"lisensi tersimpan valid"];
            } else {
                // bukan offline → lisensi benar-benar tidak berlaku
                NSDictionary *j = lx_journal();
                if (st != LXLicenseNetwork) {
                    lx_kc_set(kKeychainAcct, nil);
                    lx_grace_clear();
                }
                self->_licensed = NO;
                [self showStatus:(msg ?: @"EXPIRED") color:cRed()];
                [self setProgress:0.0 text:@"NOT LICENSED"];

                if (st == LXLicenseExpired || st == LXLicenseInvalid) {
                    [self log:[NSString stringWithFormat:@"lisensi berakhir: %@", msg ?: @"?"]];
                    if (j.count) {
                        [self log:@"mengembalikan file asli otomatis…"];
                        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                            NSDictionary *res = lx_restore();
                            for (NSString *l in res[@"log"]) [self log:l];
                            dispatch_async(dispatch_get_main_queue(), ^{
                                [self log:@"patch dibatalkan karena lisensi tidak berlaku"];
                                [self setProgress:1.0 text:@"RESTORED"];
                            });
                        });
                    }
                } else {
                    [self log:@"lisensi tidak valid lagi"];
                }
            }
        });
    });
}

- (void)updateDuration:(id)exp {
    if (!exp || exp == NSNull.null) { _stDurV.text = @"LIFETIME"; return; }
    NSTimeInterval t = [exp doubleValue] - [[NSDate date] timeIntervalSince1970];
    if (t <= 0) { _stDurV.text = @"EXPIRED"; _stDurV.textColor = cRed(); return; }
    long h = (long)(t / 3600), m = (long)((t - h * 3600) / 60);
    _stDurV.text = h >= 24 ? [NSString stringWithFormat:@"%ldD %ldH", h / 24, h % 24]
                           : [NSString stringWithFormat:@"%ldH %ldM", h, m];
}

- (void)doApply {
    if (_busy) return;
    if (!_licensed) { [self log:@"tolak: lisensi belum aktif"]; [self showStatus:@"NOT LICENSED" color:cRed()]; return; }
    _busy = YES;
    [_startBtn setEnabled:NO]; [_resetBtn setEnabled:NO];
    [self setProgress:0.15 text:@"INJECTING…"];
    [self log:@"── inject dimulai ──"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *res = nil;
        @try {
            res = lx_apply(self->_cfg);
        } @catch (NSException *e) {
            res = @{ @"log": @[ [NSString stringWithFormat:@"✕ exception: %@", e.reason ?: @"?"] ],
                     @"ok": @0 };
        }
        for (NSString *l in res[@"log"]) [self log:l];
        dispatch_async(dispatch_get_main_queue(), ^{
            BOOL ok = [res[@"ok"] integerValue] > 0;
            [self setProgress:ok ? 1.0 : 0.0 text:ok ? @"INJECTED (100%)" : @"INJECT GAGAL"];
            self->_busy = NO;
            [self->_startBtn setEnabled:YES]; [self->_resetBtn setEnabled:YES];
        });
    });
}

- (void)doRestore {
    if (_busy) return;
    _busy = YES;
    [_startBtn setEnabled:NO]; [_resetBtn setEnabled:NO];
    [self setProgress:0.5 text:@"RESETTING…"];
    [self log:@"── reset dimulai ──"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *res = nil;
        @try {
            res = lx_restore();
        } @catch (NSException *e) {
            res = @{ @"log": @[ [NSString stringWithFormat:@"✕ exception: %@", e.reason ?: @"?"] ], @"ok": @0 };
        }
        for (NSString *l in res[@"log"]) [self log:l];
        dispatch_async(dispatch_get_main_queue(), ^{
            BOOL ok = [res[@"ok"] integerValue] > 0;
            [self setProgress:ok ? 1.0 : 0.0 text:ok ? @"RESTORED (100%)" : @"RESET GAGAL"];
            self->_busy = NO;
            [self->_startBtn setEnabled:YES]; [self->_resetBtn setEnabled:YES];
        });
    });
}

@end
