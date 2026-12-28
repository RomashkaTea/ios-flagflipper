#import "TerminusBridge.h"

#import "apfs.h"
#import "darksword.h"
#import "krw.h"
#import "krw_private.h"
#import "offsets.h"
#import "sandbox_token.h"

#import <Foundation/Foundation.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

extern int64_t sandbox_extension_consume(const char *token);

static BOOL gTerminusMode;
static BOOL gBackendActive;
static BOOL gFastSessionOpen;
static int gWriteSessionDepth;
static uint64_t gOurProc;
static uint64_t gOurTask;
static uint64_t gKernelBase;
static uint64_t gKernelSlide;
static NSString *gLastError = @"";

static NSString *FFSysctlString(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2) {
        return @"";
    }
    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return @"";
    }
    return [NSString stringWithUTF8String:data.bytes] ?: @"";
}

static void FFSetError(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    gLastError = message ?: @"unknown Terminus error";
}

static void FFSetErrorFromKRW(NSString *prefix) {
    NSString *detail = krw_last_error();
    FFSetError(@"%@: %@", prefix,
               detail.length ? detail : @"unknown Terminus error");
}

static void FFLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSString *path = [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/flagflipper-terminus.log"];
    NSString *entry = [NSString stringWithFormat:@"%@ %@\n",
        [NSDate date], line ?: @""];
    NSData *data = [entry dataUsingEncoding:NSUTF8StringEncoding];
    NSFileManager *files = NSFileManager.defaultManager;
    if (![files fileExistsAtPath:path]) {
        [files createFileAtPath:path contents:nil attributes:nil];
    }
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
    @try {
        [handle seekToEndOfFile];
        [handle writeData:data];
        [handle closeFile];
    } @catch (__unused NSException *exception) {
    }
}

static NSURL *FFDocumentsURL(NSString *name) {
    NSURL *documents = [NSFileManager.defaultManager
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask]
        .firstObject;
    return [documents URLByAppendingPathComponent:name];
}

static NSString *FFBootIdentity(void) {
    NSString *session = FFSysctlString("kern.bootsessionuuid");
    if (session.length) return session;
    struct timeval boot = {0};
    size_t size = sizeof(boot);
    if (sysctlbyname("kern.boottime", &boot, &size, NULL, 0) != 0) return nil;
    return [NSString stringWithFormat:@"boot-%lld-%06d",
        (long long)boot.tv_sec, (int)boot.tv_usec];
}

static NSString *FFBulkMarkerString(void) {
    return [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/terminus_bulk_session.open"];
}

static NSDate *FFBootDate(void) {
    struct timeval boot = {0};
    size_t size = sizeof(boot);
    if (sysctlbyname("kern.boottime", &boot, &size, NULL, 0) != 0 ||
        boot.tv_sec <= 0) {
        return nil;
    }
    return [NSDate dateWithTimeIntervalSince1970:
        (NSTimeInterval)boot.tv_sec + (NSTimeInterval)boot.tv_usec / 1e6];
}

static BOOL FFAdmitBulkMarker(void) {
    NSFileManager *files = NSFileManager.defaultManager;
    NSString *path = FFBulkMarkerString();
    if (![files fileExistsAtPath:path]) return YES;

    NSDictionary *attributes = [files attributesOfItemAtPath:path error:nil];
    NSDate *modified = attributes[NSFileModificationDate];
    NSDate *boot = FFBootDate();
    BOOL sameBoot = YES;
    if (modified && boot) {
        sameBoot = [modified compare:boot] != NSOrderedAscending;
    } else {
        NSString *current = FFBootIdentity();
        NSString *recorded = [[NSString stringWithContentsOfFile:path
                                                        encoding:NSUTF8StringEncoding
                                                           error:nil]
            stringByTrimmingCharactersInSet:
                NSCharacterSet.whitespaceAndNewlineCharacterSet];
        sameBoot = !(current.length && recorded.length &&
                     ![current isEqualToString:recorded]);
    }
    if (sameBoot) {
        FFSetError(@"A previous Terminus bulk session did not close; reboot before retrying.");
        return NO;
    }
    NSError *removeError = nil;
    if (![files removeItemAtPath:path error:&removeError]) {
        FFSetError(@"Could not clear stale Terminus session marker: %@",
                   removeError.localizedDescription ?: @"unknown error");
        return NO;
    }
    return YES;
}

static BOOL FFWriteBulkMarker(void) {
    NSString *bootID = FFBootIdentity() ?: @"unknown";
    NSError *writeError = nil;
    if (![bootID writeToFile:FFBulkMarkerString()
                  atomically:YES
                    encoding:NSUTF8StringEncoding
                       error:&writeError]) {
        FFSetError(@"Could not write Terminus session marker: %@",
                   writeError.localizedDescription ?: @"unknown error");
        return NO;
    }
    return YES;
}

static void FFRemoveBulkMarker(void) {
    [[NSFileManager defaultManager] removeItemAtPath:FFBulkMarkerString()
                                               error:nil];
}

static BOOL FFCanWriteOutsideContainer(void) {
    int fd = open("/var/mobile/.flagflipper_sbx_check",
                  O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return NO;
    close(fd);
    unlink("/var/mobile/.flagflipper_sbx_check");
    return YES;
}

static BOOL FFConsumeTokens(NSDictionary<NSString *, NSString *> *tokens) {
    if (![tokens isKindOfClass:NSDictionary.class] || !tokens.count) return NO;
    BOOL any = NO;
    for (NSString *path in tokens) {
        NSString *token = tokens[path];
        if (![token isKindOfClass:NSString.class] || token.length == 0) continue;
        int64_t handle = sandbox_extension_consume(token.UTF8String);
        any = any || handle >= 0;
    }
    return any && FFCanWriteOutsideContainer();
}

static BOOL FFTryConsumeCachedTokens(void) {
    NSDictionary *cache = [NSDictionary dictionaryWithContentsOfURL:
        FFDocumentsURL(@".terminus_tokens")];
    NSString *boot = FFBootIdentity();
    NSDictionary *tokens = cache[@"tokens"];
    if (!boot.length || ![cache[@"boot"] isEqual:boot] ||
        ![tokens isKindOfClass:NSDictionary.class] || !tokens.count) {
        return NO;
    }
    return FFConsumeTokens(tokens);
}

static BOOL FFResolveSelfProcess(KRWProcessInfo *infoOut) {
    KRWProcessInfo info = {0};
    NSString *failure = nil;
    if (!krw_resolve_self_process(&info, nil, &failure)) {
        FFSetError(@"Terminus could not resolve the current process: %@",
                   failure ?: @"unknown error");
        return NO;
    }
    gOurProc = info.proc;
    gOurTask = info.task;
    if (infoOut) *infoOut = info;
    return YES;
}

static void FFInstallKernelGlobals(const KRWProcessInfo *info) {
    // Struct offsets consumed by Lara's apfs helper on the iOS 27 layout.
    // The proc -> proc_ro -> ucred -> label chain is validated at runtime by
    // krw_resolve_self_process before these helpers are used.
    (void)info;
    off_proc_p_list_le_next = 0x0;
    off_proc_p_list_le_prev = 0x8;
    off_proc_p_proc_ro = 0x18;
    off_proc_p_pid = 0x60;
    off_proc_p_fd = 0xd0;
    off_proc_p_name = 0x57d;
    off_proc_ro_pr_task = 0x8;
    off_proc_ro_p_ucred = 0x30;
    off_ucred_cr_label = 0x78;
    off_task_itk_space = 0x310;
    off_task_map = 0x28;
    off_task_threads_next = 0x50;
    off_filedesc_fd_ofiles = 0x28;
    off_filedesc_fd_cdir = 0x48;
    off_fileproc_fp_glob = 0x10;
    off_fileglob_fg_data = 0x38;
    off_vnode_v_ncchildren_tqh_first = 0x30;
    off_vnode_v_nclinks_lh_first = 0x40;
    off_vnode_v_parent = 0xc0;
    off_vnode_v_data = 0xe0;
    off_vnode_v_name = 0xb8;
    off_vnode_v_mount = 0xd8;
    off_namecache_nc_vp = 0x50;
    off_namecache_nc_child_tqe_next = 0x10;
    off_label_l_perpolicy_amfi = 0x8;
    off_label_l_perpolicy_sandbox = 0x10;
    // Set the sandbox/policy constants too, in case a helper consults them.
    VM_MIN_KERNEL_ADDRESS = 0xfffffe0000000000ULL;
    VM_MAX_KERNEL_ADDRESS = 0xfffffe8fffffffffULL;
    t1sz_boot = 0x16;
    pac_mask = ~((1ULL << (64 - t1sz_boot)) - 1ULL);
}

static BOOL FFIsStableSocketCarrier(void) {
    return krw_uses_socket_carrier();
}

static int FFBeginFastIO(void) {
    if (!gBackendActive || !krw_is_ready()) {
        FFSetError(@"Terminus backend is not initialized.");
        return -1;
    }
    if (gFastSessionOpen) return 0;
    if (FFIsStableSocketCarrier()) return 0;
    if (!FFAdmitBulkMarker()) return -1;
    if (!FFWriteBulkMarker()) return -1;
    int status = krw_kread_bulk_session_begin();
    if (status != KRWStatusOK) {
        FFSetErrorFromKRW(@"Terminus bulk session begin failed");
        return status;
    }
    gFastSessionOpen = YES;
    gLastError = @"";
    return 0;
}

static int FFEndFastIO(void) {
    if (!gFastSessionOpen) return 0;
    int status = krw_kread_bulk_session_end();
    if (status != KRWStatusOK) {
        FFSetErrorFromKRW(@"Terminus bulk session cleanup failed");
        return status;
    }
    gFastSessionOpen = NO;
    FFRemoveBulkMarker();
    gLastError = @"";
    return 0;
}

static void FFDeactivateKRW(void);

static int FFActivateKRW(void) {
    if (gBackendActive && krw_is_ready()) return 0;
    if (!gTerminusMode) {
        FFSetError(@"Terminus is not active for this device.");
        return -1;
    }
    int status = krw_init(nil);
    if (status != KRWStatusOK) {
        FFSetErrorFromKRW(@"Terminus reinitialization failed");
        return status;
    }
    gBackendActive = YES;
    if (FFBeginFastIO() != 0) {
        FFLog(@"activate fast-io begin failed: %@", gLastError);
        FFDeactivateKRW();
        return -1;
    }
    KRWProcessInfo process = {0};
    if (!FFResolveSelfProcess(&process)) {
        FFLog(@"activate self-proc resolve failed: %@", gLastError);
        FFDeactivateKRW();
        return -1;
    }
    KRWInfo info = krw_info();
    gKernelBase = info.kernelBase;
    gKernelSlide = info.kernelSlide;
    FFInstallKernelGlobals(&process);
    return 0;
}

static void FFDeactivateKRW(void) {
    if (gFastSessionOpen) FFEndFastIO();
    if (krw_is_ready()) {
        int status = krw_deinit();
        if (status != KRWStatusOK) FFSetErrorFromKRW(@"Terminus cleanup failed");
    }
    gBackendActive = NO;
    gFastSessionOpen = NO;
    gOurProc = 0;
    gOurTask = 0;
    gKernelBase = 0;
    gKernelSlide = 0;
}

static BOOL FFAttemptsAllowed(NSInteger *attemptsOut, NSString *stamp,
                              NSURL *attemptsURL) {
    NSString *saved = [[NSString stringWithContentsOfURL:attemptsURL
                                                encoding:NSUTF8StringEncoding
                                                   error:nil]
        stringByTrimmingCharactersInSet:
            NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSArray<NSString *> *parts = saved.length ?
        [saved componentsSeparatedByString:@" "] : @[];
    NSInteger attempts = (parts.count == 2 && [parts[1] isEqualToString:stamp]) ?
        parts[0].integerValue : 0;
    if (attempts >= 2) {
        FFSetError(@"disabled: %ld earlier Terminus runs did not finish. Reboot or delete Documents/.terminus_attempts to try again.",
                   (long)attempts);
        return NO;
    }
    if (attemptsOut) *attemptsOut = attempts;
    return YES;
}

static void FFSetAttempts(NSURL *attemptsURL, NSInteger count, NSString *stamp,
                          BOOL armed) {
    if (armed) {
        NSString *text = [NSString stringWithFormat:@"%ld %@\n",
            (long)count, stamp];
        [text writeToURL:attemptsURL atomically:YES
                encoding:NSUTF8StringEncoding error:nil];
    } else {
        [NSFileManager.defaultManager removeItemAtURL:attemptsURL error:nil];
    }
}

BOOL FFTerminusDeviceSupported(NSString *machine, NSString *build) {
    if (![machine hasPrefix:@"iPhone"] && ![machine hasPrefix:@"iPad"]) {
        return NO;
    }
    if (build.length == 0) return NO;
    // 27.0-27.2.1 release builds are 24A/24B. Beta suffixes are handled by
    // Terminus's own geometry check and fail closed if unsupported.
    return [build hasPrefix:@"24A"] || [build hasPrefix:@"24B"];
}

NSString *FFTerminusTargetName(NSString *machine, NSString *build) {
    return [NSString stringWithFormat:@"%@-%@",
        machine.lowercaseString ?: @"", build ?: @""];
}

int FFTerminusPrepare(void (^ _Nullable logger)(NSString *line)) {
    NSString *machine = FFSysctlString("hw.machine");
    NSString *build = FFSysctlString("kern.osversion");
    if (!FFTerminusDeviceSupported(machine, build)) {
        FFSetError(@"Unsupported Terminus target %@/%@.",
                   machine.length ? machine : @"?",
                   build.length ? build : @"?");
        return KRWStatusPrimitiveFailed;
    }
    if (!FFAdmitBulkMarker()) return KRWStatusPrimitiveFailed;
    if (FFTryConsumeCachedTokens()) {
        gTerminusMode = YES;
        gLastError = @"";
        return KRWStatusOK;
    }

    NSURL *attemptsURL = FFDocumentsURL(@".terminus_attempts");
    NSString *stamp = [@(__DATE__ "_" __TIME__)
        stringByReplacingOccurrencesOfString:@" " withString:@"_"];
    NSInteger attempts = 0;
    if (!FFAttemptsAllowed(&attempts, stamp, attemptsURL)) {
        return KRWStatusPrimitiveFailed;
    }
    FFSetAttempts(attemptsURL, attempts + 1, stamp, YES);

    krw_log_block_t krwLogger = [^(NSString *line) {
        FFLog(@"%@", line);
        if (logger) logger(line);
        if ([line containsString:@"KASLR downloading exact"]) {
            FFSetAttempts(attemptsURL, attempts + 1, stamp, NO);
        } else if ([line containsString:@"KASLR kernelcache downloaded"] ||
                   [line containsString:@"KASLR kernelcache download failed"]) {
            FFSetAttempts(attemptsURL, attempts + 1, stamp, YES);
        }
    } copy];

    int status = krw_init(krwLogger);
    if (status != KRWStatusOK) {
        FFSetErrorFromKRW(@"Terminus initialization failed");
        FFSetAttempts(attemptsURL, 0, stamp, NO);
        return status;
    }

    NSString *failure = nil;
    NSDictionary<NSString *, NSString *> *tokens =
        krw_sandbox_issue_tokens(@[@"/", @"/private/var"], krwLogger,
                                 &failure);
    int closeStatus = krw_deinit();
    if (closeStatus != KRWStatusOK) {
        FFSetErrorFromKRW(@"Terminus cleanup failed after token issue");
    }
    FFSetAttempts(attemptsURL, 0, stamp, NO);
    if (!tokens.count) {
        FFSetError(@"No sandbox tokens issued: %@",
                   failure ?: @"Terminus failed to issue tokens");
        return KRWStatusPrimitiveFailed;
    }

    NSString *boot = FFBootIdentity();
    if (boot.length) {
        NSDictionary *cache = @{@"boot": boot, @"tokens": tokens};
        NSData *plist = [NSPropertyListSerialization
            dataWithPropertyList:cache
                          format:NSPropertyListBinaryFormat_v1_0
                         options:0 error:nil];
        if (plist) {
            [plist writeToURL:FFDocumentsURL(@".terminus_tokens")
                   atomically:YES];
        }
    }

    if (!FFConsumeTokens(tokens)) {
        FFSetError(@"Terminus tokens were issued but the sandbox stayed closed.");
        return KRWStatusPrimitiveFailed;
    }
    gTerminusMode = YES;
    gLastError = @"";
    return KRWStatusOK;
}

NSString *FFTerminusLastError(void) {
    return gLastError.length ? gLastError : @"unknown Terminus error";
}

void FFTerminusCleanup(void) {
    gWriteSessionDepth = 0;
    FFDeactivateKRW();
}

int FFTerminusWriteSessionBegin(void) {
    if (!gTerminusMode) return 0;
    ++gWriteSessionDepth;
    return 0;
}

int FFTerminusWriteSessionEnd(void) {
    if (!gTerminusMode) return 0;
    if (gWriteSessionDepth > 0) --gWriteSessionDepth;
    if (gWriteSessionDepth == 0 && gBackendActive) {
        int endStatus = FFEndFastIO();
        FFDeactivateKRW();
        return endStatus;
    }
    return 0;
}

BOOL FFTerminusIsActive(void) {
    return gBackendActive && krw_is_ready();
}

int FFTerminusKRead(uint64_t address, void *buffer, size_t size) {
    if (!FFTerminusIsActive()) return KRWStatusNotReady;
    int status = krw_kreadbuf(address, buffer, size);
    if (status != KRWStatusOK) FFSetErrorFromKRW(@"Terminus kernel read failed");
    return status;
}

int FFTerminusKWrite(uint64_t address, const void *buffer, size_t size) {
    if (!FFTerminusIsActive()) return KRWStatusNotReady;
    int status = krw_kwritebuf(address, buffer, size);
    if (status != KRWStatusOK) FFSetErrorFromKRW(@"Terminus kernel write failed");
    return status;
}

uint64_t FFTerminusOurProc(void) {
    return FFTerminusIsActive() ? gOurProc : 0;
}

uint64_t FFTerminusOurTask(void) {
    return FFTerminusIsActive() ? gOurTask : 0;
}

uint64_t FFTerminusKernelBase(void) {
    return FFTerminusIsActive() ? gKernelBase : 0;
}

uint64_t FFTerminusKernelSlide(void) {
    return FFTerminusIsActive() ? gKernelSlide : 0;
}

int FFFileSetOwner(const char *path, uid_t uid, gid_t gid) {
    if (!gTerminusMode) {
        return apfs_own(path, uid, gid);
    }
    BOOL standalone = gWriteSessionDepth == 0;
    FFLog(@"owner start path=%s uid=%u gid=%u depth=%d active=%d",
          path ?: "?", uid, gid, gWriteSessionDepth, gBackendActive);
    if (FFActivateKRW() != 0) {
        FFLog(@"owner activate failed: %@", gLastError);
        return -1;
    }
    if (FFBeginFastIO() != 0) {
        FFLog(@"owner fast-io begin failed: %@", gLastError);
        if (standalone) FFDeactivateKRW();
        return -1;
    }
    gLastError = @"";
    int ownerStatus = apfs_own(path, uid, gid);
    if (ownerStatus != 0) {
        FFSetError(@"APFS ownership helper failed for %s (uid=%u gid=%u)%@",
                   path ?: "?", uid, gid,
                   gLastError.length ? [NSString stringWithFormat:@": %@", gLastError] : @"");
        FFLog(@"owner apfs failed: %@", gLastError);
    } else {
        gLastError = @"";
        FFLog(@"owner ok path=%s uid=%u gid=%u", path ?: "?", uid, gid);
    }
    if (standalone) {
        int endStatus = FFEndFastIO();
        FFDeactivateKRW();
        if (endStatus != 0) return -1;
    }
    return ownerStatus;
}
