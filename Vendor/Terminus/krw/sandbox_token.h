#import <Foundation/Foundation.h>

#import "krw.h"

NS_ASSUME_NONNULL_BEGIN

/// Live process objects resolved through the exact kernel's PID hash and the
/// verified proc_ro/ucred/label relationships.
typedef struct {
    uint32_t kernelVABits;
    uint64_t proc;
    uint64_t procRO;
    uint64_t task;
    uint64_t ucred;
    uint64_t label;
    uint64_t sandbox;
} KRWProcessInfo;

/// Resolves the current process and its credential/sandbox chain from the
/// active KRW session. Returns NO and sets `failure` on any broken link.
FOUNDATION_EXPORT BOOL krw_resolve_self_process(
    KRWProcessInfo *_Nullable info,
    krw_log_block_t _Nullable logger,
    NSString *_Nullable *_Nullable failure);

/// Issues read-write sandbox extension tokens for `paths` on top of an
/// initialized Terminus session (krw_init must have returned KRWStatusOK).
///
/// The process first consumes an ordinary read-write extension for its own
/// container. That extension's kernel record is then located through
/// pid_hash -> proc -> proc_ro -> ucred -> label -> sandbox -> extension set
/// and its path length is cleared, which makes it a prefix of every path.
/// While it is in that state the sandbox lets the process issue read-write
/// extensions for the requested paths. The record is discarded afterwards by
/// releasing its handle.
///
/// Returns path -> token; pass a token to sandbox_extension_consume() in any
/// process of the same user to gain read-write file access below that path
/// (Unix permissions still apply). Returns nil and sets `failure` on error.
FOUNDATION_EXPORT NSDictionary<NSString *, NSString *> *_Nullable
krw_sandbox_issue_tokens(NSArray<NSString *> *paths,
                         krw_log_block_t _Nullable logger,
                         NSString *_Nullable *_Nullable failure);

NS_ASSUME_NONNULL_END
