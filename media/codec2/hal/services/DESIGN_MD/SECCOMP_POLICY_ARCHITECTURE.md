# Codec2 Seccomp Policies

This directory (`seccomp_policy/`) contains the Minijail/Seccomp-bpf policies applied to the Codec2 HAL service.

## 1. System Implementation, Architecture & Behavior

### Configurations
This component does not have any Codec2 configuration parameters. It only provides static syscall allowlists for Minijail.

### Component Overview
The policies define an allowlist of system calls (syscalls) that the `android.hardware.media.c2-service` is permitted to execute. Each architecture (arm, arm64, riscv64, x86, x86_64) has a dedicated `.policy` file to account for ABI differences in system call numbering and naming.

### Data Flow & Behavior
1. At process startup (before the Binder thread pool is started), `vendor.cpp` calls `android::SetUpMinijail()`.
2. The minijail runtime loads the compiled `.policy` file from `/vendor/etc/seccomp_policy/`.
3. If the process attempts a syscall not explicitly allowed by the policy, the kernel instantly terminates the process with a `SIGSYS`.

## 2. Requirements Mapping

### System Requirements
- **Sandboxing**: The Codec2 HAL processes untrusted media streams. To prevent an exploit in a codec from compromising the entire system, the process is heavily sandboxed.
- **Architecture Parity**: Every supported CPU architecture must have a matching policy file to guarantee the service boots correctly on all form factors.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding Sycalls**: If a new hardware codec driver requires a new syscall (e.g., specific `ioctl` commands or memory mapping flags), you must add it to the respective `.policy` files.
- **Extended Policies**: For vendor-specific overlays that shouldn't modify the core policy, additions can be made to the `android.hardware.media.c2-extended-seccomp_policy` file.

### Regression Prevention
- **Cross-Architecture Consistency**: When adding a generic syscall (like `mmap` or `read`), ensure it is added across all architecture `.policy` files, not just the one currently being tested.
- **Auditing `SIGSYS`**: When testing new features, monitor `logcat` for `audit` and `SIGSYS` messages. If the C2 service crashes immediately upon a specific operation, it is highly likely a missing seccomp permission.
