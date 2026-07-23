# HAL Service Process, Sandbox & Seccomp Security (`HAL_SERVICE_PROCESS`)

The **HAL Service Process** framework (located in `frameworks/av/media/codec2/hal/services/vendor.cpp`, `StoreImpl.cpp`, and `seccomp_policy/`) manages the standalone execution binary, service registration, vendor store discovery, and security isolation policies for the Codec2 HAL daemon (`android.hardware.media.c2-default-service`).

---

## 1. Process Lifecycle & Binary Daemon

On modern Android devices, hardware media codecs run in an isolated, out-of-process HAL service daemon:

```text
/vendor/bin/hw/android.hardware.media.c2-default-service
```

### Init Startup (`.rc` and manifest):
*   Started early during boot by `init` via `android.hardware.media.c2-default-service.rc`.
*   Advertises its supported HAL interfaces (HIDL `@1.2` or stable AIDL `IComponentStore`) in the device VINTF manifest (`manifest_media_c2_default.xml`).
*   Runs under dedicated security credentials (user `media`, group `mediadrm`, `gpu`, `camera`).

---

## 2. Service Initialization Flow (`vendor.cpp`)

<pre class="mermaid">
sequenceDiagram
    autonumber
    participant Init as init / OS Boot
    participant Service as HAL Service Main (vendor.cpp)
    participant Store as StoreImpl (Vendor Store)
    participant ServiceManager as ServiceManager (hwservicemanager / binder)

    Init->>Service: Exec main()
    Service->>Service: Set up process thread pools & binder concurrency
    Service->>Store: Get Vendor ComponentStore Instance
    Store->>Store: Scan vendor partition for codec dynamic libraries (.so)
    Service->>ServiceManager: Register AIDL / HIDL IComponentStore interface ("default")
    ServiceManager-->>Service: Service active & listening for binder requests
</pre>

1.  **Process Setup**: Configures process binder thread pools (`ABinderProcess_setThreadPoolMaxThreadCount(16)`).
2.  **Vendor Store Creation**: Obtains the `StoreImpl` singleton that manages hardware codec components on the vendor partition.
3.  **Registration**: Registers the store handle with ServiceManager under the service name `default` (or custom vendor service names).

---

## 3. Vendor Store Implementation (`StoreImpl`)

`StoreImpl` implements `C2ComponentStore` for vendor hardware codecs:

*   **Plugin Trait Registry**: Maintains a dynamic map of installed codec drivers (e.g. `c2.vendor.avc.decoder`, `c2.vendor.hevc.encoder`).
*   **Dynamic Loading**: Lazy-loads codec dynamic shared libraries (`.so`) from `/vendor/lib64/` when `createInterface()` or `createComponent()` is called.
*   **Store Parameter Caching (`StoreParameterCache`)**: Caches global store-level parameters (e.g. global memory limits, system vendor extensions) so client queries do not incur duplicate HAL library loads.

---

## 4. Seccomp Policy & Sandbox Security Isolation

Because video decoders parse untrusted media file payloads from the internet, they are prime targets for remote code execution exploits. To mitigate attack surfaces, Codec2 HAL daemons are strictly sandboxed using Linux **Seccomp Filters**:

### Policy Files (`seccomp_policy/`):
*   `android.hardware.media.c2-default-arm64.policy`
*   `android.hardware.media.c2-default-x86_64.policy`
*   `android.hardware.media.c2-default-riscv64.policy`

### System Call Enforcement:
*   **Allowlisted System Calls**: Restricts syscalls to memory mapping (`mmap`, `madvise`), binder IPC (`ioctl` with binder commands), memory allocation (`brk`, `futex`), and fence operations (`sync_file_range`).
*   **Blocked System Calls**: Explicitly blocks process creation (`execve`, `fork`), file system writes outside allowed descriptors, and arbitrary network socket creation.
*   **Crash Handling**: Any disallowed system call immediately triggers a SIGSYS signal, causing the kernel to terminate the compromised HAL process instantly, preventing privilege escalation.
