//go:build windows
// +build windows

package wslcli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const localSystemSID = "S-1-5-18"

const (
	privilegeSecurity      = "SeTcbPrivilege"                // required by WTSQueryUserToken
	privilegeAssignToken   = "SeAssignPrimaryTokenPrivilege" // required by CreateProcessAsUser
	privilegeIncreaseQuota = "SeIncreaseQuotaPrivilege"      // required by CreateProcessAsUser
)

// ErrNoConsoleUser is returned when wsl2host runs as a service under a system
// account but no interactive user is logged in. WSL distributions are
// registered per user, so there is nothing to manage until a user logs in.
var ErrNoConsoleUser = errors.New("no interactive user is logged in to the active console session")

// runWSL runs wsl.exe with the given arguments.
//
// WSL distributions are registered per interactive user. A Windows service
// running as LocalSystem cannot see any of them, which makes `wsl -l -v` fail
// with exit code 0xffffffff. When this process runs as LocalSystem the command
// is therefore executed in the security context of the user logged into the
// active console session. In every other case wsl.exe is run directly.
func runWSL(args ...string) ([]byte, error) {
	if !isLocalSystem() {
		return runWSLDirect(args...)
	}
	stdout, stderr, exitCode, err := runAsConsoleUser(args...)
	if err != nil {
		return nil, err
	}
	if exitCode != 0 {
		return stdout, &CommandError{ExitCode: int(exitCode), Stderr: string(stderr)}
	}
	return stdout, nil
}

// runWSLDirect runs wsl.exe in the current security context.
func runWSLDirect(args ...string) ([]byte, error) {
	cmd := exec.Command("wsl.exe", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return stdout, &CommandError{ExitCode: exitErr.ExitCode(), Stderr: stderr.String()}
		}
		return nil, err
	}
	return stdout, nil
}

// isLocalSystem reports whether the current process token is LocalSystem.
func isLocalSystem() bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return false
	}
	return user.User.Sid.String() == localSystemSID
}

// runAsConsoleUser launches wsl.exe in the active console user's session and
// returns its stdout, stderr and exit code.
func runAsConsoleUser(args ...string) (stdout, stderr []byte, exitCode uint32, err error) {
	// Enabling this is best effort: LocalSystem normally holds it already.
	_ = enablePrivileges(privilegeSecurity)

	sessionID := windows.WTSGetActiveConsoleSessionId()
	if sessionID == 0xffffffff {
		return nil, nil, 0, ErrNoConsoleUser
	}

	var userToken windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &userToken); err != nil {
		if errors.Is(err, windows.ERROR_NO_TOKEN) {
			return nil, nil, 0, ErrNoConsoleUser
		}
		return nil, nil, 0, fmt.Errorf("failed to get token for console session %d: %w", sessionID, err)
	}
	defer userToken.Close()

	_ = enablePrivileges(privilegeAssignToken, privilegeIncreaseQuota)

	// Build the user's environment so wsl.exe resolves the user's profile and
	// distribution registry under HKCU rather than LocalSystem's.
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, userToken, false); err == nil {
		defer windows.DestroyEnvironmentBlock(env)
	} else {
		env = nil
	}

	return runProcessAsUser(userToken, env, "wsl.exe", args)
}

// enablePrivileges enables the named privileges on the current process token.
// Privileges that are not held are ignored.
func enablePrivileges(names ...string) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()

	var firstErr error
	for _, name := range names {
		if err := enablePrivilege(token, name); err != nil && !errors.Is(err, windows.ERROR_NOT_ALL_ASSIGNED) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func enablePrivilege(token windows.Token, name string) error {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, namePtr, &luid); err != nil {
		return err
	}
	privs := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{
			{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED},
		},
	}
	return windows.AdjustTokenPrivileges(token, false, &privs, 0, nil, nil)
}

// runProcessAsUser starts name with args using the supplied primary token and
// returns the child's stdout, stderr and exit code.
func runProcessAsUser(token windows.Token, env *uint16, name string, args []string) (stdout, stderr []byte, exitCode uint32, err error) {
	exePath, err := resolveExecutable(name)
	if err != nil {
		return nil, nil, 0, err
	}

	stdinRead, stdinWrite, err := newPipe()
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to create stdin pipe: %w", err)
	}
	stdoutRead, stdoutWrite, err := newPipe()
	if err != nil {
		closeHandles(stdinRead, stdinWrite)
		return nil, nil, 0, fmt.Errorf("failed to create stdout pipe: %w", err)
	}
	stderrRead, stderrWrite, err := newPipe()
	if err != nil {
		closeHandles(stdinRead, stdinWrite, stdoutRead, stdoutWrite)
		return nil, nil, 0, fmt.Errorf("failed to create stderr pipe: %w", err)
	}

	// The parent keeps stdinWrite, stdoutRead and stderrRead; the child gets the
	// other ends. Mark the parent ends non-inheritable.
	for _, h := range []windows.Handle{stdinWrite, stdoutRead, stderrRead} {
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
			closeHandles(stdinRead, stdinWrite, stdoutRead, stdoutWrite, stderrRead, stderrWrite)
			return nil, nil, 0, fmt.Errorf("failed to make pipe handle non-inheritable: %w", err)
		}
	}

	// Wrap the parent ends so they are closed exactly once.
	parentIn := os.NewFile(uintptr(stdinWrite), "wsl-stdin")
	parentOut := os.NewFile(uintptr(stdoutRead), "wsl-stdout")
	parentErr := os.NewFile(uintptr(stderrRead), "wsl-stderr")
	defer parentIn.Close()
	defer parentOut.Close()
	defer parentErr.Close()

	// The child ends must stay open until CreateProcessAsUser has duplicated
	// them into the new process.
	childHandles := []windows.Handle{stdinRead, stdoutWrite, stderrWrite}
	closeChildHandles := func() {
		for _, h := range childHandles {
			_ = windows.CloseHandle(h)
		}
		childHandles = nil
	}
	defer closeChildHandles()

	attrList, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to create process attribute list: %w", err)
	}
	defer attrList.Delete()

	// Only inherit the three standard handles, never any other handle the
	// service happens to hold open.
	if err := attrList.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&childHandles[0]), uintptr(len(childHandles))*unsafe.Sizeof(childHandles[0])); err != nil {
		return nil, nil, 0, fmt.Errorf("failed to restrict inherited handles: %w", err)
	}

	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW
	si.ShowWindow = windows.SW_HIDE
	si.StdInput = stdinRead
	si.StdOutput = stdoutWrite
	si.StdErr = stderrWrite
	si.ProcThreadAttributeList = attrList.List()
	si.Desktop = windows.StringToUTF16Ptr("winsta0\\default")

	appNamePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, nil, 0, err
	}
	var cmdLine strings.Builder
	cmdLine.WriteString(syscall.EscapeArg(exePath))
	for _, a := range args {
		cmdLine.WriteByte(' ')
		cmdLine.WriteString(syscall.EscapeArg(a))
	}
	cmdLinePtr, err := windows.UTF16PtrFromString(cmdLine.String())
	if err != nil {
		return nil, nil, 0, err
	}

	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_NO_WINDOW)
	if err := windows.CreateProcessAsUser(token, appNamePtr, cmdLinePtr, nil, nil, true, flags, env, nil, &si.StartupInfo, &pi); err != nil {
		return nil, nil, 0, fmt.Errorf("failed to start %s as console user: %w", name, err)
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)

	// The child owns its ends now; close our copies so the pipes reach EOF when
	// it exits, and close stdin so the child sees end-of-file.
	closeChildHandles()
	_ = parentIn.Close()

	var outBuf, errBuf bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&outBuf, parentOut)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&errBuf, parentErr)
	}()

	if _, err := windows.WaitForSingleObject(pi.Process, windows.INFINITE); err != nil {
		// Unblock the readers before returning.
		_ = parentOut.Close()
		_ = parentErr.Close()
		wg.Wait()
		return nil, nil, 0, fmt.Errorf("failed to wait for %s: %w", name, err)
	}
	if err := windows.GetExitCodeProcess(pi.Process, &exitCode); err != nil {
		_ = parentOut.Close()
		_ = parentErr.Close()
		wg.Wait()
		return nil, nil, 0, fmt.Errorf("failed to read exit code for %s: %w", name, err)
	}

	wg.Wait()
	return outBuf.Bytes(), errBuf.Bytes(), exitCode, nil
}

// newPipe creates an anonymous pipe whose ends are both inheritable. The caller
// is responsible for clearing the inherit flag on the end the parent keeps.
func newPipe() (read, write windows.Handle, err error) {
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	if err := windows.CreatePipe(&read, &write, &sa, 0); err != nil {
		return 0, 0, err
	}
	return read, write, nil
}

func closeHandles(handles ...windows.Handle) {
	for _, h := range handles {
		_ = windows.CloseHandle(h)
	}
}

// resolveExecutable finds the absolute path of name, falling back to the system
// directory when it is not on the (possibly minimal) service PATH.
func resolveExecutable(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		if abs, aerr := filepath.Abs(p); aerr == nil {
			return abs, nil
		}
		return p, nil
	}
	if root := os.Getenv("SystemRoot"); root != "" {
		p := filepath.Join(root, "System32", name)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("failed to locate %s", name)
}
