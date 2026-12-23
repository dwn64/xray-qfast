package libv2ray

import (
	"context"
	"fmt"
	"runtime/debug"

	xerrors "github.com/xtls/xray-core/common/errors"
)

// The exported functions in this package are bound into libgojni.so by
// gomobile and called from the Android app's threads. There is no Go recover
// boundary on the JNI side: a panic that reaches the Go runtime aborts the whole
// process (SIGABRT), which the user sees as "VPN suddenly disappeared and the
// app crashed". Every exported entry point therefore defers one of the guards
// below, which turns a panic into a failed call the app can report and logs the
// panic with its stack so the underlying bug stays diagnosable.

// bridgePanicError records a recovered panic and turns it into an error.
func bridgePanicError(operation string, recovered any) error {
	xerrors.LogError(context.Background(), "libv2ray: ", operation, " recovered from a panic: ", recovered, "\n", string(debug.Stack()))
	return fmt.Errorf("%s: internal error: %v", operation, recovered)
}

// guardBridgeError must be deferred by an exported entry point that returns an
// error. On a panic it replaces the returned error.
func guardBridgeError(operation string, err *error) {
	if recovered := recover(); recovered != nil {
		*err = bridgePanicError(operation, recovered)
	}
}

// guardBridgeString must be deferred by an exported entry point that returns a
// string and no error. On a panic it yields the empty string.
func guardBridgeString(operation string, out *string) {
	if recovered := recover(); recovered != nil {
		*out = ""
		_ = bridgePanicError(operation, recovered)
	}
}

// guardBridgeLog must be deferred by an exported entry point that returns
// nothing. It cannot report the failure to the caller, so it logs it.
func guardBridgeLog(operation string) {
	if recovered := recover(); recovered != nil {
		_ = bridgePanicError(operation, recovered)
	}
}

// guardBridgeInt64Error must be deferred by an exported entry point that
// returns (int64, error). On a panic it sets the int64 result to fallback and
// replaces err.
func guardBridgeInt64Error(operation string, out *int64, fallback int64, err *error) {
	if recovered := recover(); recovered != nil {
		*out = fallback
		*err = bridgePanicError(operation, recovered)
	}
}

// guardBridgeController must be deferred by NewCoreController. On a panic it
// logs the stack and ensures a valid non-nil controller is still returned.
func guardBridgeController(operation string, s CoreCallbackHandler, out **CoreController) {
	if recovered := recover(); recovered != nil {
		_ = bridgePanicError(operation, recovered)
		if *out == nil {
			*out = &CoreController{CallbackHandler: s}
		}
	}
}
