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

// ============================================================ container via MHA
// MobileContainerManager mempercayai CodeDirectory identifier sebagai kunci
// otorisasi. Dengan bundle id "com.apple.mobile.MobileHouseArrest", query
// class-2 + flags 0x900000000 mengembalikan container app lain, dan
// container_object_sandbox_extension_activate memberi R/W selama aktif.
// Referensi: 0xjohnnydev/MobileHouseArrest-PoC

#import <xpc/xpc.h>
#import <fcntl.h>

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

static NSString *lx_mha_activate(NSString *bundleID, uint64_t flags) {
    void *lib = lx_cm_lib();
    if (!lib) return nil;

    lx_cquery_t  (*q_create)(void)                  = dlsym(lib, "container_query_create");
    void         (*q_class)(lx_cquery_t, uint64_t)   = dlsym(lib, "container_query_set_class");
    void         (*q_ids)(lx_cquery_t, xpc_object_t) = dlsym(lib, "container_query_set_identifiers");
    void         (*q_flags)(lx_cquery_t, uint64_t)   = dlsym(lib, "container_query_operation_set_flags");
    void         (*q_part)(lx_cquery_t, uint64_t)    = dlsym(lib, "container_query_operation_set_part");
    lx_cobject_t (*q_result)(lx_cquery_t)            = dlsym(lib, "container_query_get_single_result");
    void         (*q_free)(lx_cquery_t)              = dlsym(lib, "container_query_free");
    lx_cobject_t (*o_copy)(lx_cobject_t)             = dlsym(lib, "container_object_copy");
    const char * (*o_path)(lx_cobject_t)             = dlsym(lib, "container_object_get_path");
    char *       (*o_token)(lx_cobject_t)            = dlsym(lib, "container_copy_sandbox_token");
    bool         (*o_activate)(lx_cobject_t, bool)   = dlsym(lib, "container_object_sandbox_extension_activate");

    if (!q_create || !q_class || !q_ids || !q_flags || !q_result || !q_free ||
        !o_copy || !o_path || !o_token || !o_activate) {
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
    if (tok) free(tok);
    BOOL ok = tokenOK && o_activate(obj, false);
    LOG(@"MHA %@ -> %@ flags=0x%llx token=%d active=%d",
        bundleID, root, (unsigned long long)flags, tokenOK, ok);
    q_free(q);

    if (!ok) return nil;
    // obj sengaja TIDAK di-free: extension hidup selama objek ada.
    static NSMutableArray *keep = nil;
    if (!keep) keep = [NSMutableArray array];
    [keep addObject:[NSValue valueWithPointer:obj]];
    return root;
}

static NSString *lx_container_for_bundle(NSString *bundleID) {
    static const uint64_t fs[3] = { 0x900000000ULL, 0x8100000000ULL, 0x0ULL };
    for (int i = 0; i < 3; i++) {
        NSString *p = lx_mha_activate(bundleID, fs[i]);
        if (p.length) return p;
    }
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

    // sandbox extension mati setelah app di-background / restart.
    // Aktifkan ulang untuk setiap bundle yang tercatat SEBELUM menyentuh file.
    NSMutableDictionary<NSString *, NSString *> *containers = [NSMutableDictionary dictionary];
    for (NSString *dest in j.allKeys) {
        NSString *bundle = j[dest][@"bundle"];
        if (!bundle.length || containers[bundle]) continue;
        NSString *c = lx_container(bundle);
        if (c) {
            containers[bundle] = c;
            [log addObject:[NSString stringWithFormat:@"🔓 akses ulang: %@", bundle]];
        } else {
            containers[bundle] = @"";
            [log addObject:[NSString stringWithFormat:@"✕ tidak bisa akses: %@", bundle]];
        }
    }

    for (NSString *dest in j.allKeys) {
        NSDictionary *e = j[dest];
        if (![e isKindOfClass:NSDictionary.class]) continue;

        // path tersimpan berisi UUID container lama — bisa berubah / tidak valid
        // lagi setelah app di-background. Bangun ulang dari container segar.
        NSString *bundle = e[@"bundle"];
        NSString *rel    = e[@"rel"];
        NSString *actual = dest;
        if (bundle.length && rel.length) {
            NSString *c = containers[bundle];
            if (c.length) actual = [c stringByAppendingPathComponent:rel];
        }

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

// ============================================================ UI (Hexsa style)
static UIColor *LXGold(void)      { return [UIColor colorWithRed:0.96 green:0.78 blue:0.24 alpha:1]; }
static UIColor *LXGoldDeep(void)  { return [UIColor colorWithRed:0.72 green:0.50 blue:0.10 alpha:1]; }
static UIColor *LXInk(void)       { return [UIColor colorWithRed:0.04 green:0.04 blue:0.05 alpha:1]; }
static UIColor *LXPanel(void)     { return [UIColor colorWithRed:0.09 green:0.09 blue:0.11 alpha:1]; }
static UIColor *LXLine(void)      { return [UIColor colorWithRed:0.36 green:0.28 blue:0.10 alpha:1]; }

@interface LXButton : UIControl
@property (nonatomic, strong) UILabel *title;
@property (nonatomic, strong) CAGradientLayer *grad;
@property (nonatomic, assign) BOOL danger;
@end

@implementation LXButton
- (instancetype)initWithTitle:(NSString *)t danger:(BOOL)danger {
    if ((self = [super init])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        _danger = danger;
        _grad = [CAGradientLayer layer];
        _grad.colors = danger
            ? @[(id)[UIColor colorWithRed:0.55 green:0.14 blue:0.14 alpha:1].CGColor,
                (id)[UIColor colorWithRed:0.34 green:0.07 blue:0.07 alpha:1].CGColor]
            : @[(id)LXGold().CGColor, (id)LXGoldDeep().CGColor];
        _grad.startPoint = CGPointMake(0, 0);
        _grad.endPoint   = CGPointMake(0, 1);
        _grad.cornerRadius = 12;
        [self.layer insertSublayer:_grad atIndex:0];
        self.layer.cornerRadius = 12;
        self.layer.borderWidth = 1;
        self.layer.borderColor = (danger
            ? [UIColor colorWithRed:0.85 green:0.35 blue:0.35 alpha:0.9]
            : [UIColor colorWithRed:1.0 green:0.93 blue:0.62 alpha:0.9]).CGColor;
        self.layer.masksToBounds = NO;

        _title = [UILabel new];
        _title.translatesAutoresizingMaskIntoConstraints = NO;
        _title.text = t;
        _title.textAlignment = NSTextAlignmentCenter;
        _title.font = [UIFont systemFontOfSize:16 weight:UIFontWeightHeavy];
        _title.textColor = danger ? [UIColor whiteColor] : LXInk();
        [self addSubview:_title];
        [NSLayoutConstraint activateConstraints:@[
            [_title.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [_title.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
        ]];
    }
    return self;
}
- (void)layoutSubviews {
    [super layoutSubviews];
    _grad.frame = self.bounds;
    _grad.cornerRadius = 12;
}
- (void)setHighlighted:(BOOL)h {
    [super setHighlighted:h];
    self.alpha = h ? 0.72 : 1.0;
}
@end

@interface LXVC : UIViewController <UITextFieldDelegate>
@end

@implementation LXVC {
    UIScrollView *_scroll;
    UIView *_card;
    UIImageView *_logo;
    UILabel *_titleLbl, *_subLbl, *_statusLbl;
    UITextView *_log;
    LXButton *_applyBtn, *_resetBtn;
    UILabel *_targetLbl, *_pathLbl;
    LXConfig *_cfg;
    NSMutableArray<NSString *> *_lines;
    BOOL _busy;

    BOOL _licensed;
    UIView *_gate;          // overlay kalau belum berlisensi
    UITextField *_keyField;
    UILabel *_gateMsg;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = LXInk();
    _lines = [NSMutableArray array];

    // ---- header gradient backdrop
    UIView *glow = [UIView new];
    glow.translatesAutoresizingMaskIntoConstraints = NO;
    glow.backgroundColor = [UIColor colorWithRed:0.10 green:0.08 blue:0.03 alpha:1];
    glow.layer.cornerRadius = 0;
    [self.view addSubview:glow];

    _scroll = [UIScrollView new];
    _scroll.translatesAutoresizingMaskIntoConstraints = NO;
    _scroll.alwaysBounceVertical = YES;
    _scroll.showsVerticalScrollIndicator = NO;
    [self.view addSubview:_scroll];

    UIView *content = [UIView new];
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [_scroll addSubview:content];

    // ---- logo
    _logo = [[UIImageView alloc] initWithImage:[UIImage imageNamed:@"AppIcon60x60@3x"]];
    _logo.translatesAutoresizingMaskIntoConstraints = NO;
    _logo.contentMode = UIViewContentModeScaleAspectFit;
    _logo.layer.cornerRadius = 21;
    _logo.layer.masksToBounds = YES;
    _logo.layer.borderWidth = 1;
    _logo.layer.borderColor = [UIColor colorWithRed:0.55 green:0.42 blue:0.14 alpha:1].CGColor;
    [content addSubview:_logo];

    // ---- title
    _titleLbl = [UILabel new];
    _titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _titleLbl.text = @"HEXSA";
    _titleLbl.font = [UIFont systemFontOfSize:30 weight:UIFontWeightBlack];
    _titleLbl.textColor = LXGold();
    _titleLbl.textAlignment = NSTextAlignmentCenter;
    [content addSubview:_titleLbl];

    _subLbl = [UILabel new];
    _subLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _subLbl.text = @"DELTA FORCE INJECTOR";
    _subLbl.font = [UIFont systemFontOfSize:11 weight:UIFontWeightSemibold];
    _subLbl.textColor = [UIColor colorWithRed:0.55 green:0.48 blue:0.30 alpha:1];
    _subLbl.textAlignment = NSTextAlignmentCenter;
    _subLbl.attributedText = ({
        NSMutableAttributedString *a = [[NSMutableAttributedString alloc]
            initWithString:@"D E L T A   F O R C E   I N J E C T O R"];
        [a addAttribute:NSKernAttributeName value:@(1.4)
                   range:NSMakeRange(0, a.length)];
        a;
    });
    [content addSubview:_subLbl];

    // ---- status pill
    _statusLbl = [UILabel new];
    _statusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _statusLbl.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightMedium];
    _statusLbl.textColor = [UIColor colorWithRed:0.60 green:0.60 blue:0.62 alpha:1];
    _statusLbl.textAlignment = NSTextAlignmentCenter;
    _statusLbl.numberOfLines = 2;
    _statusLbl.text = @"siap";
    [content addSubview:_statusLbl];

    // ---- target card
    _card = [UIView new];
    _card.translatesAutoresizingMaskIntoConstraints = NO;
    _card.backgroundColor = LXPanel();
    _card.layer.cornerRadius = 14;
    _card.layer.borderWidth = 1;
    _card.layer.borderColor = LXLine().CGColor;
    [content addSubview:_card];

    UILabel *cap = [UILabel new];
    cap.translatesAutoresizingMaskIntoConstraints = NO;
    cap.text = @"TARGET";
    cap.font = [UIFont systemFontOfSize:10 weight:UIFontWeightBold];
    cap.textColor = LXGoldDeep();
    [_card addSubview:cap];

    _targetLbl = [UILabel new];
    _targetLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _targetLbl.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    _targetLbl.textColor = [UIColor whiteColor];
    _targetLbl.text = @"—";
    [_card addSubview:_targetLbl];

    _pathLbl = [UILabel new];
    _pathLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _pathLbl.font = [UIFont monospacedSystemFontOfSize:9 weight:UIFontWeightRegular];
    _pathLbl.textColor = [UIColor colorWithRed:0.52 green:0.52 blue:0.55 alpha:1];
    _pathLbl.numberOfLines = 3;
    _pathLbl.text = @"—";
    [_card addSubview:_pathLbl];

    [NSLayoutConstraint activateConstraints:@[
        [cap.topAnchor constraintEqualToAnchor:_card.topAnchor constant:12],
        [cap.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [_targetLbl.topAnchor constraintEqualToAnchor:cap.bottomAnchor constant:4],
        [_targetLbl.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [_targetLbl.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-14],
        [_pathLbl.topAnchor constraintEqualToAnchor:_targetLbl.bottomAnchor constant:5],
        [_pathLbl.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [_pathLbl.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-14],
        [_pathLbl.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-12],
    ]];

    // ---- buttons
    _applyBtn = [[LXButton alloc] initWithTitle:@"INJECT" danger:NO];
    [_applyBtn addTarget:self action:@selector(doApply) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:_applyBtn];

    _resetBtn = [[LXButton alloc] initWithTitle:@"RESET" danger:YES];
    [_resetBtn addTarget:self action:@selector(doRestore) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:_resetBtn];

    // ---- log
    _log = [UITextView new];
    _log.translatesAutoresizingMaskIntoConstraints = NO;
    _log.backgroundColor = [UIColor colorWithRed:0.06 green:0.06 blue:0.07 alpha:1];
    _log.textColor = [UIColor colorWithRed:0.62 green:0.66 blue:0.62 alpha:1];
    _log.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    _log.editable = NO;
    _log.layer.cornerRadius = 12;
    _log.layer.borderWidth = 1;
    _log.layer.borderColor = [UIColor colorWithRed:0.16 green:0.16 blue:0.18 alpha:1].CGColor;
    _log.textContainerInset = UIEdgeInsetsMake(10, 10, 10, 10);
    _log.text = @"";
    [content addSubview:_log];

    UILayoutGuide *g = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [glow.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [glow.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [glow.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [glow.heightAnchor constraintEqualToConstant:220],

        [_scroll.topAnchor constraintEqualToAnchor:g.topAnchor],
        [_scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [_scroll.bottomAnchor constraintEqualToAnchor:g.bottomAnchor],

        [content.topAnchor constraintEqualToAnchor:_scroll.topAnchor],
        [content.leadingAnchor constraintEqualToAnchor:_scroll.leadingAnchor],
        [content.trailingAnchor constraintEqualToAnchor:_scroll.trailingAnchor],
        [content.bottomAnchor constraintEqualToAnchor:_scroll.bottomAnchor],
        [content.widthAnchor constraintEqualToAnchor:_scroll.widthAnchor],

        [_logo.topAnchor constraintEqualToAnchor:content.topAnchor constant:18],
        [_logo.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],
        [_logo.widthAnchor constraintEqualToConstant:86],
        [_logo.heightAnchor constraintEqualToConstant:86],

        [_titleLbl.topAnchor constraintEqualToAnchor:_logo.bottomAnchor constant:10],
        [_titleLbl.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],

        [_subLbl.topAnchor constraintEqualToAnchor:_titleLbl.bottomAnchor constant:2],
        [_subLbl.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],

        [_statusLbl.topAnchor constraintEqualToAnchor:_subLbl.bottomAnchor constant:10],
        [_statusLbl.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:24],
        [_statusLbl.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-24],

        [_card.topAnchor constraintEqualToAnchor:_statusLbl.bottomAnchor constant:14],
        [_card.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:18],
        [_card.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-18],

        [_applyBtn.topAnchor constraintEqualToAnchor:_card.bottomAnchor constant:16],
        [_applyBtn.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:18],
        [_applyBtn.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-18],
        [_applyBtn.heightAnchor constraintEqualToConstant:52],

        [_resetBtn.topAnchor constraintEqualToAnchor:_applyBtn.bottomAnchor constant:10],
        [_resetBtn.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:18],
        [_resetBtn.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-18],
        [_resetBtn.heightAnchor constraintEqualToConstant:52],

        [_log.topAnchor constraintEqualToAnchor:_resetBtn.bottomAnchor constant:16],
        [_log.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:18],
        [_log.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-18],
        [_log.heightAnchor constraintEqualToConstant:220],
        [_log.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-20],
    ]];

    [self reloadCfg];
    [self buildGate];
    [self checkStoredLicense];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    static BOOL ran = NO;
    if (ran) return;
    ran = YES;
    [self bootSequence];
}

- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }

- (void)reloadCfg {
    _cfg = lx_load_config();
    if (!_cfg || !_cfg.targets.count) {
        _targetLbl.text = @"belum ada target";
        _pathLbl.text = @"isi config.json lalu buka ulang app";
        return;
    }
    LXTarget *t = _cfg.targets.firstObject;
    LXFileRule *r = t.files.firstObject;
    _targetLbl.text = t.display;
    _pathLbl.text = r ? r.rel : @"—";
}

- (void)appendLine:(NSString *)s {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self->_lines addObject:s];
        if (self->_lines.count > 400) [self->_lines removeObjectAtIndex:0];
        self->_log.text = [self->_lines componentsJoinedByString:@"\n"];
        NSRange r = NSMakeRange(self->_log.text.length, 0);
        [self->_log scrollRangeToVisible:r];
    });
}

- (void)setBusy:(BOOL)b title:(NSString *)s {
    _busy = b;
    _applyBtn.enabled = !b;
    _resetBtn.enabled = !b;
    _applyBtn.alpha = (!b || 1) ? (b ? 0.5 : 1.0) : 1.0;
    _resetBtn.alpha = b ? 0.5 : 1.0;
    if (s) _statusLbl.text = s;
}

- (void)haptic:(int)style {
    UIImpactFeedbackGenerator *h = [[UIImpactFeedbackGenerator alloc] initWithStyle:style];
    [h impactOccurred];
}

- (void)bootSequence {
    [self appendLine:[NSString stringWithFormat:@"📁 %@/config.json", lx_ws()]];
    [self appendLine:[NSString stringWithFormat:@"📦 %@/payloads/", lx_ws()]];
    void *cmlib = lx_cm_lib();
    [self appendLine:cmlib ? @"✔ containermanager dimuat"
                           : @"✕ containermanager gagal dimuat"];

    NSDictionary *j = lx_journal();
    if (j.count) {
        [self appendLine:[NSString stringWithFormat:@"⏳ journal: %lu file menunggu reset",
                          (unsigned long)j.count]];
        for (NSString *d in j) {
            [self appendLine:[NSString stringWithFormat:@"   %@", d.lastPathComponent]];
        }
        _statusLbl.text = @"ada patch aktif — tekan RESET";
        _statusLbl.textColor = [UIColor colorWithRed:1.0 green:0.72 blue:0.25 alpha:1];
    } else {
        _statusLbl.text = cmlib ? @"siap — MHA aktif" : @"siap (mode terbatas)";
    }
}


// ---------------- license gate
- (void)buildGate {
    _gate = [UIView new];
    _gate.translatesAutoresizingMaskIntoConstraints = NO;
    _gate.backgroundColor = [UIColor colorWithRed:0.03 green:0.03 blue:0.04 alpha:1];
    _gate.hidden = YES;
    [self.view addSubview:_gate];
    [NSLayoutConstraint activateConstraints:@[
        [_gate.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [_gate.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_gate.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [_gate.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
    ]];

    UILabel *lock = [UILabel new];
    lock.translatesAutoresizingMaskIntoConstraints = NO;
    lock.text = @"HEXSA";
    lock.font = [UIFont systemFontOfSize:34 weight:UIFontWeightBlack];
    lock.textColor = LXGold();
    lock.textAlignment = NSTextAlignmentCenter;
    [_gate addSubview:lock];

    UILabel *sub = [UILabel new];
    sub.translatesAutoresizingMaskIntoConstraints = NO;
    sub.text = @"masukkan license key";
    sub.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    sub.textColor = [UIColor colorWithRed:0.55 green:0.50 blue:0.36 alpha:1];
    sub.textAlignment = NSTextAlignmentCenter;
    [_gate addSubview:sub];

    _keyField = [UITextField new];
    _keyField.translatesAutoresizingMaskIntoConstraints = NO;
    _keyField.placeholder = @"XXXX-XXXX-XXXX";
    _keyField.textAlignment = NSTextAlignmentCenter;
    _keyField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    _keyField.autocorrectionType = UITextAutocorrectionTypeNo;
    _keyField.font = [UIFont monospacedSystemFontOfSize:17 weight:UIFontWeightSemibold];
    _keyField.textColor = [UIColor whiteColor];
    _keyField.backgroundColor = LXPanel();
    _keyField.layer.cornerRadius = 12;
    _keyField.layer.borderWidth = 1;
    _keyField.layer.borderColor = LXLine().CGColor;
    _keyField.returnKeyType = UIReturnKeyGo;
    _keyField.delegate = self;
    [_gate addSubview:_keyField];

    LXButton *activate = [[LXButton alloc] initWithTitle:@"AKTIFKAN" danger:NO];
    activate.translatesAutoresizingMaskIntoConstraints = NO;
    [activate addTarget:self action:@selector(doActivate) forControlEvents:UIControlEventTouchUpInside];
    [_gate addSubview:activate];

    _gateMsg = [UILabel new];
    _gateMsg.translatesAutoresizingMaskIntoConstraints = NO;
    _gateMsg.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    _gateMsg.textColor = [UIColor colorWithRed:1 green:0.45 blue:0.45 alpha:1];
    _gateMsg.textAlignment = NSTextAlignmentCenter;
    _gateMsg.numberOfLines = 0;
    [_gate addSubview:_gateMsg];

    UILabel *hint = [UILabel new];
    hint.translatesAutoresizingMaskIntoConstraints = NO;
    hint.text = [NSString stringWithFormat:@"device: %@", lx_device_id()];
    hint.font = [UIFont monospacedSystemFontOfSize:9 weight:UIFontWeightRegular];
    hint.textColor = [UIColor colorWithRed:0.38 green:0.38 blue:0.42 alpha:1];
    hint.textAlignment = NSTextAlignmentCenter;
    hint.numberOfLines = 2;
    [_gate addSubview:hint];

    [NSLayoutConstraint activateConstraints:@[
        [lock.centerYAnchor constraintEqualToAnchor:_gate.centerYAnchor constant:-150],
        [lock.centerXAnchor constraintEqualToAnchor:_gate.centerXAnchor],

        [sub.topAnchor constraintEqualToAnchor:lock.bottomAnchor constant:6],
        [sub.centerXAnchor constraintEqualToAnchor:_gate.centerXAnchor],

        [_keyField.topAnchor constraintEqualToAnchor:sub.bottomAnchor constant:28],
        [_keyField.leadingAnchor constraintEqualToAnchor:_gate.leadingAnchor constant:32],
        [_keyField.trailingAnchor constraintEqualToAnchor:_gate.trailingAnchor constant:-32],
        [_keyField.heightAnchor constraintEqualToConstant:52],

        [activate.topAnchor constraintEqualToAnchor:_keyField.bottomAnchor constant:14],
        [activate.leadingAnchor constraintEqualToAnchor:_gate.leadingAnchor constant:32],
        [activate.trailingAnchor constraintEqualToAnchor:_gate.trailingAnchor constant:-32],
        [activate.heightAnchor constraintEqualToConstant:52],

        [_gateMsg.topAnchor constraintEqualToAnchor:activate.bottomAnchor constant:16],
        [_gateMsg.leadingAnchor constraintEqualToAnchor:_gate.leadingAnchor constant:32],
        [_gateMsg.trailingAnchor constraintEqualToAnchor:_gate.trailingAnchor constant:-32],

        [hint.bottomAnchor constraintEqualToAnchor:_gate.safeAreaLayoutGuide.bottomAnchor constant:-20],
        [hint.leadingAnchor constraintEqualToAnchor:_gate.leadingAnchor constant:24],
        [hint.trailingAnchor constraintEqualToAnchor:_gate.trailingAnchor constant:-24],
    ]];
}

- (BOOL)textFieldShouldReturn:(UITextField *)tf { [self doActivate]; return YES; }

- (void)checkStoredLicense {
    NSString *saved = lx_kc_get(kKeychainAcct);
    if (!saved.length) { [self showGate:@"belum ada key"]; return; }
    _keyField.text = saved;
    [self verifyKey:saved];
}

- (void)showGate:(NSString *)msg {
    _licensed = NO;
    _gate.hidden = NO;
    _gateMsg.text = msg ?: @"";
    [_gate.superview bringSubviewToFront:_gate];
}

- (void)hideGate {
    _licensed = YES;
    _gate.hidden = YES;
}

- (void)doActivate {
    NSString *k = [_keyField.text stringByTrimmingCharactersInSet:
                   NSCharacterSet.whitespaceAndNewlineCharacterSet].uppercaseString;
    if (!k.length) { _gateMsg.text = @"key kosong"; return; }
    _gateMsg.text = @"memeriksa…";
    _gateMsg.textColor = [UIColor colorWithRed:0.96 green:0.78 blue:0.24 alpha:1];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *info = nil; NSString *msg = nil;
        LXLicenseState st = lx_validate(k, &info, &msg);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (st == LXLicenseValid) {
                lx_kc_set(kKeychainAcct, k);
                [self hideGate];
                [self haptic:UIImpactFeedbackStyleHeavy];
                [self appendLine:[NSString stringWithFormat:@"✔ lisensi aktif · device %@",
                                  lx_device_id()]];
                if (info[@"expires_at"]) {
                    NSDate *d = [NSDate dateWithTimeIntervalSince1970:[info[@"expires_at"] doubleValue]];
                    NSDateFormatter *f = [NSDateFormatter new];
                    f.dateFormat = @"yyyy-MM-dd HH:mm";
                    [self appendLine:[NSString stringWithFormat:@"   berlaku sampai %@", [f stringFromDate:d]]];
                }
                _statusLbl.text = @"✔ lisensi aktif";
                _statusLbl.textColor = LXGold();
            } else {
                _gateMsg.textColor = [UIColor colorWithRed:1 green:0.45 blue:0.45 alpha:1];
                _gateMsg.text = msg ?: @"key tidak valid";
                [self haptic:UIImpactFeedbackStyleRigid];
                if (st == LXLicenseTampered) [self showGate:@"respons tidak sah — koneksi mungkin dicegat"];
            }
        });
    });
}

- (void)verifyKey:(NSString *)k {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *info = nil; NSString *msg = nil;
        LXLicenseState st = lx_validate(k, &info, &msg);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (st == LXLicenseValid) {
                [self hideGate];
                [self appendLine:@"✔ lisensi tersimpan masih valid"];
            } else {
                lx_kc_set(kKeychainAcct, nil);
                [self showGate:msg ?: @"lisensi tidak valid lagi"];
            }
        });
    });
}

- (void)doApply {
    if (_busy) return;
    if (!_licensed) { [self showGate:@"aktifkan lisensi dulu"]; return; }
    [self haptic:UIImpactFeedbackStyleMedium];
    [self setBusy:YES title:@"menginject…"];
    [self appendLine:@"── INJECT ──"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *res = lx_apply(self->_cfg);
        for (NSString *l in res[@"log"]) {
            dispatch_async(dispatch_get_main_queue(), ^{ [self appendLine:l]; });
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            BOOL ok = [res[@"ok"] integerValue] > 0;
            _statusLbl.text = ok ? @"✔ terinject" : @"✕ gagal";
            _statusLbl.textColor = ok ? LXGold() : [UIColor colorWithRed:1 green:0.42 blue:0.42 alpha:1];
            [self setBusy:NO title:nil];
            [self haptic:ok ? UIImpactFeedbackStyleHeavy : UIImpactFeedbackStyleRigid];
        });
    });
}

- (void)doRestore {
    if (_busy) return;
    // RESET selalu diizinkan — file asli harus bisa dikembalikan
    // walau lisensi sudah tidak berlaku.
    [self haptic:UIImpactFeedbackStyleMedium];
    [self setBusy:YES title:@"mereset…"];
    [self appendLine:@"── RESET ──"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *res = lx_restore();
        for (NSString *l in res[@"log"]) {
            dispatch_async(dispatch_get_main_queue(), ^{ [self appendLine:l]; });
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            BOOL ok = [res[@"ok"] integerValue] > 0;
            _statusLbl.text = ok ? @"✔ kembali ke asli" : @"✕ reset gagal";
            _statusLbl.textColor = ok ? LXGold() : [UIColor colorWithRed:1 green:0.42 blue:0.42 alpha:1];
            [self setBusy:NO title:nil];
            [self haptic:ok ? UIImpactFeedbackStyleHeavy : UIImpactFeedbackStyleRigid];
        });
    });
}

@end
