# Android Audio Policy Design and Implementation Overview

# Introduction

This document is a high level introduction to Android audio policy design and implementation. It covers key design principles like the separation between the [audio policy service](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h), the [audio policy manager](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.h) and the [audio policy engine](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/engine/interface/EngineInterface.h). It also describes key data structures used to represent the audio policy configuration, the current state of the system and how they are used to make routing and volume control decisions.
Important sequences like audio playback/capture start and stop, audio device connection/disconnection or call routing updates are also described with diagrams.

The intended audience are software engineers with some pre-existing knowledge of Android OS and the audio framework in particular needing to get a better understanding of the audio policy service to maintain or improve it.

# Overview

The Android audio policy subsystem is responsible for all actions requiring policy decisions, including use case volume management (e.g. different volume for media and calls), input/output device selection, and audio routing. It abstracts the complexity of diverse hardware platforms (e.g., Qualcomm, MediaTek) while exposing advanced controls for specialized domains like Android Auto, TV, Desktop and Wearables.

In the overall Android audio framework, the audio policy system shares the responsibility of routing and volume management with the Java [AudioService](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/base/services/core/java/com/android/server/audio/AudioService.java). The split between functions is driven by the following constraints.

* **Interfacing with other Java services**: most interactions with other system services (Bluetooth, Telecom, Permission…) happen via Java system APIs implemented by AudioService (via [AudioManager](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/base/media/java/android/media/AudioManager.java)). When needed, the AudioService will interact with the native audio policy service via private binder calls over a dedicated AIDL interface
* **Persistence of the audio state**: the Java AudioService whose lifecycle is tied to the system server process is less likely to restart than the native audioserver process which can be restarted when a watchdog occurs (e.g. in case of unresponsive audio hardware). In this case the audio state (connected devices, current volumes…) can be restored to the new instance of the native audio policy service.
* **Performance**: Given the audio playback and capture graph is implemented in native language and runs in the so-called native audio server process, the audio policy service is also implemented in native language and collocated in the same process. This guarantees a fast response time (latency) for frequent interactions between [audio flinger](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audioflinger/AudioFlinger.h) (audio graph) and audio policy (decision center) which happen when audio playback or capture starts and stops, devices are connected/disconnected, volume is updated…

## Key components of audio policy

The audio policy system is primarily composed of three parts:

* **[Audio Policy Service](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/) (APS)**: A native service that acts as a policy builder. It manages locking, threading, and interfaces with other Android system services
* **[Audio Policy Manager](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/) (APM)**: The central component that executes the actual management work and implements generic, common behaviors.
* **[Audio Policy Engine](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/engine/interface/EngineInterface.h)**: The customizable logic for routing and device selection. It can be "default" (hard-coded) or "configurable" (via a parameter framework).

The audio policy service and audio policy manager have been separated by design and a clear interface has been defined between the service and the manager mainly for two reasons:

- **Security vs. Logic**: The `AudioPolicyManager` is designed to be a pure "Audio Engine." It shouldn't know about Binder tokens, system package managers, or complex Android-specific app states. It only cares about "Use case X wants to go to Device Y." The `AudioPolicyService` handles the "Is App X *allowed* for use case X?" part.
- **Encapsulation**: If the audio framework were ported to a non-Android environment (e.g., a generic Linux system), the `AudioPolicyManager` could remain largely unchanged, while only the `AudioPolicyService` (the "System Integrator") would need to be rewritten to handle the new OS's security and notification model.

### Audio Policy Service

This is the **Binder service** (`media.audio_policy`) that serves as the entry point for the rest of the system (e.g., the Java [`AudioService`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/base/services/core/java/com/android/server/audio/AudioService.java), apps using [`AudioTrack`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/base/media/java/android/media/AudioTrack.java) or [`AudioRecord`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/base/media/java/android/media/AudioRecord.java)):

- **Permissions**: It validates that callers have the necessary permissions for audio operations (like recording or accessing certain devices).
- **Client Management**: It tracks all active audio clients and their requests for permission checking , concurrent capture policy, automatic audio effect enablement and spatializer/headtracking control.
- **Proxy**: It mostly delegates policy decisions to the `AudioPolicyManager`.

### Audio Policy Manager

The **core logic** of the audio policy. It maintains the global state of the audio system, including:

- **Device Tracking**: Keeps track of available hardware devices (speakers, headphones, Bluetooth, etc.) and their connection states.
- **Session Management**: Manages active audio sessions and their associated attributes (usage, content type, etc.).
- **Decision-Making**: When an app wants to play audio, the manager decides which output stream and physical device to use.
- **Routing & Volume**: It calculates the best route for audio based on current priorities (e.g., a phone call has higher priority than music) and determines the appropriate volume level.

### Audio Policy Engine

A pluggable component used by the Manager to encapsulate the **routing and volume logic**.

* **Default Engine**: Contains static, hardcoded logic for typical Android behavior.
* **Configurable Engine**: Uses a parameter-framework for dynamic, OEM-specific configurations, often found in automotive or specialized hardware.

# Audio Policy Service

## Overview

Beyond forwarding calls to the `AudioPolicyManager`, the [`AudioPolicyService`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.cpp) serves as the "System Integrator." It bridges the high-level policy logic with other Android system services, security frameworks, and specialized hardware features.
In particular, it fulfills the following functions:

* Audio Policy Manager initialization and configuration loading from the audio HAL
* Thread safety ensuring APM state integrity
* Asynchronous API calls to allow delayed controls and avoid deadlocks with audio flinger (AF)
* Permission checks
* Concurrent capture privacy policy implementation
* Spatial audio and headtracking control
* Automatic audio effects application based on the audio use case.

## Initialization and APM Lifecycle

The APS is responsible for the actual **loading and unloading** of the policy engine. It finds the appropriate shared library (`libaudiopolicyenginedefault.so` or `libaudiopolicyengineconfigurable.so`) and instantiates the `AudioPolicyManager` at boot.

The initialization of the audio policy system involves a multi-stage process that moves from service creation to the full loading of the hardware topology.

### Service Creation

* **Constructor**: APS initializes its core components, including the [`AudioCommandThread`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h) instances, the [`Spatializer`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/Spatializer.cpp), and the [`NativePermissionController`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudiopermission/include/media/NativePermissionController.h).
* **[`onFirstRef()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.cpp;q=onFirstRef)**: This is the real entry point. It calls `loadAudioPolicyManager()` and then instantiates the APM.

### Loading the Engine and Manager

* **[`loadAudioPolicyManager()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.cpp;q=loadAudioPolicyManager)**: APS attempts to find a vendor-specific manager library (`libaudiopolicymanagercustom.so`). If not found, it falls back to the default `createAudioPolicyManager` factory.
* **Engine Selection**: The factory reads the system configuration and loads the appropriate engine library (`libaudiopolicyenginedefault.so` or `libaudiopolicyengineconfigurable.so`).
* **Manager Instantiation**: The `AudioPolicyManager` is created, receiving pointers to the selected Engine and the [**`AudioPolicyClientInterface`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/AudioPolicyInterface.h;q=AudioPolicyClientInterface).

### APM Initialization

The [`initialize()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=initialize) method in APM performs the final setup:

* **Engine Init**: Links the APM as the observer for the Engine.
* **Hardware Discovery ([`onNewAudioModulesAvailableInt`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=onNewAudioModulesAvailableInt))**: APM iterates through all declared hardware modules (HALs).
* **Interface Validation**: For each HAL, APM opens "temporary" output and input streams to confirm the HAL is reachable and to populate dynamic capabilities (like HDMI supported formats).
* **Primary Output Selection**: APM identifies the "Primary" output thread (usually the one with [`AUDIO_OUTPUT_FLAG_PRIMARY`](https://cs.android.com/android/platform/superproject/+/android-latest-release:system/media/audio/include/system/audio-hal-enums.h?q=AUDIO_OUTPUT_FLAG_PRIMARY)) and caches it.
* **State Sync**: Finally, it updates its internal routing caches and notifies the system that the audio topology is ready.

## Locking Scheme and Deadlock Prevention

The APS manages complex concurrency across multiple threads and process boundaries. To ensure stability and prevent deadlocks, it uses a strict locking hierarchy enforced by the [`audio_utils::mutex`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/include/audio_utils/mutex.h) framework.

### The Core Mutexes

The APS relies on several specialized mutexes, each protecting a specific subset of the system state:

* **[`mMutex` (`kAudioPolicyService_Mutex`)](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h;l=1133)**: The primary service lock. It protects the `AudioPolicyManager` (APM) instance and core service state. Most Binder calls ([`getOutputForAttr`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=getOutputForAttr), [`setDeviceConnectionState`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=setDeviceConnectionState)) are executed under this lock.
* **[`mNotificationClientsMutex`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h;q=mNotificationClientsMutex) (`kAudioPolicyService_NotificationClientsMutex`)**: Protects the list of registered notification clients (`mNotificationClients`). This is separated from the main lock to avoid blocking the main policy logic while performing Binder calls to external listeners.
* **`AudioCommandThread::mMutex` (`kCommandThread_Mutex`)**: Protects the command queue within the APS background threads.
* **[`UidPolicy::mMutex`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h;q=UidPolicy::mMutex) (`kUidPolicy_Mutex`)**: Protects the app state cache (Foreground/Background) and UID-to-permission mappings.
* **[`AudioPolicyEffects::mMutex`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyEffects.h;q=mMutex) (`kAudioPolicyEffects_Mutex`)**: Protects the maps of automatic pre-post-processing effects.

### The Deadlock Prevention Hierarchy

Android audio follows a strict "Locking Order." Mutexes must always be acquired from "Top" to "Bottom." If a thread needs two locks, it must acquire them in the defined order:

1. `kAudioPolicyEffects_Mutex` (Top)
2. `kAudioPolicyService_Mutex`
3. `kCommandThread_Mutex`
4. `kUidPolicy_Mutex`
5. `kAudioPolicyService_NotificationClientsMutex` (Bottom)

**Critical Inversion Rule**: Methods in **`AudioPolicyEffects`** should **never** be called while holding **`APS::mMutex`**. Because effects management might trigger callbacks to the service (which would try to re-acquire `mMutex`), holding the service lock while entering the effects layer would cause a circular wait (deadlock).

### Lock Scoping and Responsiveness

* **[`AutoCallerClear`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h;q=AutoCallerClear)**: A helper class (`AutoCallerClear`) is used within locked blocks to clear the Binder calling identity. This ensures that the code executed under the lock (especially in the Manager) runs with the high privileges of the `audioserver` process, regardless of which app triggered the call.
* **Release Before Wait**: The `AudioCommandThread` always unlocks its mutex before calling into [`AudioSystem`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudioclient/include/media/AudioSystem.h) or [`IAudioFlinger`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudioclient/include/media/IAudioFlinger.h) and re-locks it afterward. This "gap" in locking allows other commands to be queued while a slow HAL operation is in progress.

## Audio Policy Service Command Threads

To ensure the high-level policy logic remains responsive and to prevent deadlocks, the `AudioPolicyService` (APS) offloads many of its interactions with `AudioFlinger` and the HAL to dedicated background threads.

### Synchronous vs. Asynchronous APIs

The interaction between the Audio Policy Manager (APM) and AudioFlinger (via the `AudioPolicyClientInterface`) is a mix of direct (synchronous) and queued (asynchronous) calls.

#### **Synchronous APIs (Direct Binder/Call)**

These methods are executed immediately on the caller's thread (usually the Binder thread handling an app request).

* **[`getOutputForAttr()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=getOutputForAttr)** / **[`startOutput()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=startOutput)**: These call `AudioPolicyManager` directly and need to block until the necessary actions are performed and return a result.
* **[`getInputForAttr()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=getInputForAttr)** / **[`startInput()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=startInput)** / **[`stopInput()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=stopInput)** / **[`releaseInput()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=releaseInput)**: These call `AudioPolicyManager` directly and need to block until the necessary actions are performed and return a result. They do not present any risk of cross deadlock between APM and AF.
* **[`openOutput()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=openOutput)** / **[`openInput()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=openInput)**: These call `AudioFlinger` directly to create mixer/record threads. APM needs the resulting handle *immediately* to continue its logic.
* **[`loadHwModule()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=loadHwModule)**: Required during initialization to build the system topology.
* **[`getAudioPort()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=getAudioPort)**: Simple state queries.
* **[`checkPermissionForInput()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.cpp;q=checkPermissionForInput)**: Security checks must happen before any resource is allocated.

#### **Asynchronous APIs (Via Command Thread)**

These methods return immediately to the APM, but the actual work is queued and executed later.

* **[`stopOutput()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=stopOutput)** / **[`releaseOutput()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=releaseOutput)**: These present a risk of cross deadlock between APM and AF and AF does not expect a synchronous result.
* **[`createAudioPatch()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=createAudioPatch)** / **[`releaseAudioPatch()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=releaseAudioPatch)**: Queued to prevent policy logic from blocking on HAL hardware configuration.
* **[`setPortVolume()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=setPortVolume)**: Volume can be delayed and processed asynchronously to ensure smooth transitions without stalling the policy manager.
* **[`invalidateTracks()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=invalidateTracks)**: The signal to clients to re-create tracks is sent via the command thread to decouple the policy update from the client's recovery logic.

### Why use Command Threads?

* **Responsiveness**: The `AudioPolicyManager` logic is protected by a global mutex (`mMutex`). If a HAL call (like `setParameters`) hangs or is slow, it would block *all* other audio requests (like volume changes or new tracks) if done synchronously.
* **Deadlock Prevention**: `AudioPolicyService`, `AudioFlinger`, and `AudioService` (Java) have complex cross-dependencies. Queuing commands helps break circular wait conditions where APS is waiting for AF, and AF is trying to call back into APS.
* **Command Batching and Delay**: The command thread allows for delaying routing or volume updates. APM can say "Route this track to the speaker, but wait 200ms for the previous track to fade out." The command thread handles this timing.

### The Two Command Threads

APS maintains two separate instances of AudioCommandThread:

* **`mAudioCommandThread` ("ApmAudio")**:
  * **Role**: Handles standard configuration commands that affect routing and volume.
  * **[Commands](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h;l=620)**: `SET_VOLUME`, `SET_PARAMETERS`, `SET_VOICE_VOLUME`, `CREATE_AUDIO_PATCH`, `RELEASE_AUDIO_PATCH`…
* **`mOutputCommandThread` ("ApmOutput")**:
  * **Role**: Specifically handles the **stopping and releasing** of output streams as well as all asynchronous callbacks to AudioService.
  * **Commands**: `STOP_OUTPUT`, `RELEASE_OUTPUT`, `UPDATE_AUDIOPORT_LIST`, `UPDATE_AUDIOPATCH_LIST`…

**Reason for Separation**: Closing an output stream can involve complex cleanups in `AudioFlinger` and the HAL that might take significant time. By having a separate thread, a "Stop" command on one stream won't block a "Set Volume" or "New Patch" command on another.

The AF locking scheme prevents delayed commands from applying to a stale thread after closing: For instance, given `closeOutput` is executed synchronously,
It is possible that a delayed volume command for a client on this output mixer is processed after the output has been closed: in this case, the AF will
drop the command because the closed output is not in the thread list anymore.

### Advanced Command Queue Management. Intelligent Filtering

The `AudioCommandThread` does more than just queueing; it implements intelligent filtering in [`insertCommand_l`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.cpp;l=2462) to prevent redundant work and ensure consistency.
To prevent redundant work and IPC overhead, the command thread filters the queue:

* **Parameters**: If two commands set the same parameter key for the same output, the older command is removed.
* **Patches**: If a "Release Patch" is queued for a handle that has a pending "Create Patch," the system may cancel both to avoid unnecessary hardware toggling.


When a new command is inserted, the thread scans the pending queue from newest to oldest. If it finds a "similar" command scheduled for a later time, it may merge or delete the old one:

* **`SET_PORTS_VOLUME`**: If a new command sets the volume for a list of ports, the thread checks pending commands for the same output. It removes any port IDs from the *old* commands that are now covered by the *new* command.
* **`CREATE_AUDIO_PATCH`**: If a new patch is requested for a handle that already has a pending patch or release, the older one is often suppressed to avoid "yo-yoing" the hardware state.

#### **Handling Delays and Wake Lock**

The command thread holds a **Partial Wake Lock** as long as there are pending commands in the queue, ensuring the CPU doesn't sleep before the hardware configuration is complete.

* **Chronological Sorting**: Commands are inserted into the queue sorted by their execution time (`systemTime() + delayMs`).
* **Precise Waiting**: The `threadLoop` calculates the time remaining until the first command is due and uses `mWaitWorkCV.wait_for()` to sleep until exactly that moment.
* **Power Management**: As soon as a command is added to an empty queue, the thread acquires a **Partial Wake Lock**. This ensures the CPU doesn't go to sleep while a delayed routing or volume command is pending. The wake lock is only released when the queue becomes empty.

#### **Timeout and Orphan Handling**

For commands that require a response (like `CREATE_AUDIO_PATCH` when called with a wait flag):

* If the caller stops waiting (timeout), the command still eventually executes in the background.
* **Orphan Cleanup**: If a `CREATE_AUDIO_PATCH` finishes but the thread sees that the caller has already timed out and "given up," the `AudioCommandThread` automatically issues a **`RELEASE_AUDIO_PATCH`** for that handle to ensure hardware resources aren't leaked.

## Permission Checks

The APS implements all permission checks needed before accepting an audio capture request or even for certain playback request (to specific audio endpoints or using reserved use cases).

Permission checks happen mainly in:

* [`getInputForAttr`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;l=829) for capture permission
* [`getOutputForAttr`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;l=354) for playback permission
* [`registerPolicyMixes`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=registerPolicyMixes), [`createAudioPatch`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=createAudioPatch) for privileged routing permission

A **Native Cache ([`NativePermissionController`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudiopermission/include/media/NativePermissionController.h))** is used to avoid synchronous Binder deadlocks with the Java system server during high-frequency audio requests.

**Implementation**:

* **`NativePermissionController`**: A Binder service that implements the `INativePermissionController` AIDL interface.
* **Push Model**: The Java `AudioService` "pushes" permission updates (UID state, package names, target SDK versions) down to this native controller whenever they change in the system.
* **`IPermissionProvider`**: The internal C++ interface used by APS to query this cache. It allows for near-instant validation of:
  * `checkPermission(PermissionEnum, UID)`: Verifies if a UID holds a specific audio permission.
  * `getHighestTargetSdkForUid(UID)`: Used to determine if legacy privacy rules apply to an app.
  * `doesUidPermitPlaybackCapture(UID)`: Checks manifest-level opt-outs for audio sniffing.
* **Security**: This design ensures that even if the system server is under heavy load, the audio service can still make sub-millisecond security decisions without blocking on an external process.

## Concurrent Capture Policy

The **Concurrent Capture Policy** (implemented in [`updateUidStates_l`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.cpp;l=872)) manages how multiple applications share the microphone. Unlike playback, which is usually mixed, capture is strictly regulated for privacy.

### Core Rules for Concurrency:

1. **The "TOP" App Wins**: The application currently in the foreground (with UI focus) is always allowed to capture (unless a privacy-sensitive use case is active and the app does not have permission to capture in this case).
2. **Latest Active Fallback**: If no active client has a UI on top, the most recently started capture session is treated as the "TOP" candidate.
3. **Privacy Sensitive Preemption**: An app can mark its capture as "Privacy Sensitive" (`AUDIO_FLAG_CAPTURE_PRIVATE`).
   * A sensitive capture will silence any active "regular" captures unless they are privileged.
   * If two sensitive captures are active, the `TOP` one wins.
4. **Assistant and Accessibility Exceptions**:
   * The **Active Assistant** can capture `HOTWORD` in the background unless a privacy-sensitive capture use case is active (app or a call).
   * **Accessibility Services** can capture concurrently with the Assistant or if they are in the foreground.
5. **Virtual Sources**: Sources like `REMOTE_SUBMIX` or `VOICE_CALL` uplink/downlink are considered "virtual" and are exempt from standard concurrency silencing (though they have their own privileged permission checks).
6. **Telephony Priority**: During an active phone call, most background capture is silenced unless the app holds the `BYPASS_CONCURRENT_RECORD_AUDIO_RESTRICTION` permission.

#### Privacy Enforcement ([**`UidPolicy`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h;q=UidPolicy))

The `AudioPolicyService` acts as the privacy monitor for all capture sessions:

* **UID Monitoring**: APS listens to state changes from the `ActivityManager`.
* **Foreground vs. Background**: If an app moves to the background, APS marks its capture session as **Silenced**.
* **Execution**: APS tells `AudioFlinger` to fill the app's recording buffers with **zeros** while the app is silenced. This prevents background apps from "eavesdropping" on the microphone while maintaining a seamless experience if the app returns to the foreground.

**`UidPolicy` Implementation**:

* APS registers a **`BnUidObserver`** with the system's `ActivityManager`.
  * When an app's state changes (e.g., moves from Foreground to Background), APS receives an `onUidStateChanged` callback.
  * **Enforcement**: APS calls `updateUidStates_l()`, which iterates through all active `AudioRecordClient` objects. If a background UID doesn't have a "privileged" exemption (like Assistant or A11y), APS calls `setAppState_l(UID, APP_STATE_IDLE)`. This tells AudioFlinger to continue the capture session but fill the buffers with **silence (zeros)**.

**Silencing Mechanism:** The policy is enforced through **silencing** rather than killing the stream:

* When the policy determines an app is no longer allowed to capture, APS calls `setAppState_l(UID, APP_STATE_IDLE)`.
* APS sends a signal to **AudioFlinger** for that specific client.
* AudioFlinger continues to run the `RecordThread`, but instead of copying data from the HAL, it writes **zeros** into the app's buffer.
* This ensures that if the app regains priority (e.g., the user switches back to it), the audio stream resumes instantly without having to re-initialize the hardware.


**[`SensorPrivacyPolicy`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h;q=SensorPrivacyPolicy) Implementation**:

* APS implements a [**`BnSensorPrivacyListener`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/native/libs/sensorprivacy/include/sensorprivacy/SensorPrivacyManager.h;q=SensorPrivacyListener) to monitor the global microphone toggle.
  * When the privacy switch is toggled, [`onSensorPrivacyChanged`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.cpp;q=onSensorPrivacyChanged) is triggered.
  * **Enforcement**: Similar to UidPolicy, APS triggers a re-evaluation of all capture clients, forcing them into a silenced state if the mic is globally disabled.

### Client Tracking

The APS maintains a list of descriptors for active playback and capture clients (`AudioPlaybackClient` / `AudioRecordClient`), These lists are maintained in `AudioPolicyService.h` (e.g., `mAudioPlaybackClients`).

* **Maintenance**: Client descriptors are added when `getOutputForAttr`/`getInputForAttr` is called and removed during `releaseOutput`/`releaseInput`.
* **Role**: **The client descriptors are used for System Integration and Security**.
  * **Binder Context**: They store the `AttributionSourceState` (UID, PID, Package Name) which is required for interacting with the system's Permission and AppOps services.
  * **Notification Management**: They track which apps are active to trigger system-wide callbacks (like the microphone icon in the status bar).
  * **Silencing Logic**: They store the "silenced" state used by the `UidPolicy`. Since silencing is a service-level security feature (replacing data with zeros), it is tracked here.
  * **Effect Coordination**: They bridge the client session to the `AudioPolicyEffects` system.

## Spatial Audio Control ([`service/Spatializer.*`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/Spatializer.h))

This class handles **Spatial Audio** (3D sound) features.

- **3D Rendering**: Manages the setup for binaural or virtualized multichannel audio.
- **Head Tracking**: Interfaces with sensors to adjust the audio field based on the user's head position.

**Lifecycle Management**: APS creates the `Spatializer` singleton in its `onFirstRef()` method.

The [`Spatializer`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/Spatializer.h) class is a singleton because current spatial audio design exposes a single spatializer instance at the system SDK API.
The UI only allows for global spatial audio controls targeting a single spatializer effect.

**Integration with APM**:

* `Spatializer` implements a [**`SpatializerPolicyCallback`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/Spatializer.h;q=SpatializerPolicyCallback).
  * When it needs to start 3D rendering, it calls APS, which sends a `CHECK_SPATIALIZER_OUTPUT` command to the `mOutputCommandThread`.
  * This thread eventually calls `AudioPolicyManager::getSpatializerOutput()`, which ensures a specialized "Spatializer Mixer" is opened in AudioFlinger.

### The SpatializerPoseController

The `Spatializer` class delegates the complex task of sensor data processing and orientation calculation to the [**`SpatializerPoseController`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/SpatializerPoseController.h).

* **Role**: It acts as the bridge between the Android **Sensor Subsystem** and the audio virtualization engine.
* **Threaded Processing**: It maintains its own internal thread to handle high-frequency sensor updates (quaternions) without blocking the main audio service threads.
* **Sensor Coordination**: It manages the lifecycle of the [**`SensorPoseProvider`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libheadtracking/include/media/SensorPoseProvider.h), which retrieves data from IMUs (Inertial Measurement Units) located in the user's head (headphones) and optionally the screen (phone/tablet).
* **Interface**: It publishes results via a `Listener` interface, providing the final **Head-to-Stage** pose to the Spatializer.

### Interaction with `libheadtracking`

The `SpatializerPoseController` does not implement the math for 3D orientation directly. Instead, it uses **`libheadtracking`**, a specialized mathematical library.

* **Entry Point**: It instantiates and configures a [**`HeadTrackingProcessor`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libheadtracking/include/media/HeadTrackingProcessor.h).
* **Input Flow**: The controller feeds the processor with raw head poses, screen poses, and display orientation.
* **Output Flow**: It calls `calculate()` on the processor and retrieves the aggregated **Stage Pose** (relative to the head).

### libheadtracking

`libheadtracking` provides the following foundational features:

* **Prediction**: Uses "Twist" (the time-derivative of a pose) to extrapolate and predict the user's head position, compensating for Bluetooth and sensor latency.
* **Stillness Detection**: Identifies when the user's head or the screen has been stable for a period. This triggers **auto-centering** or forces a fallback to Static mode if sensor data becomes unreliable.
* **Operational Modes**:
   * **Static**: Sound stage moves with the head (no tracking).
   * **World-relative**: Sound stage stays fixed in the physical world.
   * **Screen-relative**: Sound stage stays fixed relative to the phone/tablet screen, even as the user moves both.
* **Orientation Compensation**: Adjusts the coordinate system when the user rotates the device between Portrait and Landscape modes.
* **Rate Limiting**: Smooths out abrupt jumps in audio caused by mode switches or manual recenter operations, preventing audible clicks or "teleporting" sound sources.

## AudioPolicyEffects ([`service/AudioPolicyEffects.*`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyEffects.h))

Manages automatic audio effects application based on the active audio use case.
For example, it automatically enables Acoustic Echo Cancellation (AEC) or Noise Suppression (NS) when a VoIP call starts.

* **Configuration**: Upon service boot, `AudioPolicyEffects` parses the device's audio effects configuration from the AIDL audio policy configuration.
* **Data Model**: It builds a map of `audio_source_t` (e.g., `VOICE_COMMUNICATION`) to a list of `EffectDescriptor` objects.
* **Execution**:
  * When a new record track is created via `getInputForAttr`, APS checks if there are any predefined effects for that source.
  * It uses an internal [**`AudioEffect`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudioclient/include/media/AudioEffect.h) bridge to tell AudioFlinger to instantiate the effect (like AEC or NS) and attach it to the Record Thread's effect chain.
  * This ensures that every VoIP app automatically gets echo cancellation without the app developer having to manually manage the effect lifecycle.

# Audio Policy Manager

## Overview

The Audio Policy Manager (APM) implements the core control logic for audio routing and volume.

It contains a representation of the possible audio routes (derived from the topology provided by the audio HAL configuration API) and the list of connected audio endpoints (source and sink devices).

It also maintains a list of active playback and capture clients with their attributes as well as information on the system states useful to routing and volume decisions (e.g. is a call active?).

Based on this information it builds the desired audio graph in audio flinger and the audio HALs, realizing the requested audio paths between playback and capture clients in applications and input and output devices.

The APM also decides which volume to apply to a given playback session (depending on the use case and sink device), how to apply it (in the AF software mixer or audio HAL gain controller) and compute the actual gain in dB from the UI index based on volume curves provided by the audio policy configuration.

## Key concepts

This section presents the key concepts used by the audio policy manager to represent the audio playback and capture use cases, the available resources to create audio connections between sources and sinks and the resulting audio graphs.

### Audio Attributes

**Audio Attributes** ([`audio_attributes_t`](https://cs.android.com/android/platform/superproject/+/android-latest-release:system/media/audio/include/system/audio.h;q=audio_attributes_t)) describe **why** and **how** audio is being played or captured. This allows for more granular policy decisions.
Audio Attributes provide the following information:
**Usage**: The intent of the audio (most important field). E.g:  `USAGE_MEDIA`, `USAGE_VOICE_COMMUNICATION`, `USAGE_ALARM`.
**Content Type**: The nature of the sound. E.g: `CONTENT_TYPE_MUSIC`, `CONTENT_TYPE_SPEECH`, `CONTENT_TYPE_SONIFICATION`.
**Flags:** Special processing or behavior requests. E.g: `FLAG_AUDIBILITY_ENFORCED`, `FLAG_LOW_LATENCY`, `FLAG_HW_AV_SYNC`.
**Tags:** Flexible, key-value style metadata for vendor-specific use cases. E.g: `addr=<>`, `VX_AOSP_SAMPLESOUND`, `VX_AOSP_BIDIRECTIONAL`.

### Audio Volume Groups

**Volume Groups** ([`volume_group_t`](https://cs.android.com/android/platform/superproject/+/android-latest-release:system/media/audio/include/system/audio.h;q=volume_group_t))  handle Gain Control. Multiple audio usages can share the same Volume Group (e.g., `USAGE_MEDIA` and `USAGE_GAME` usually share the "Music" volume slider). The Volume Group provides the math (curves) to translate a UI volume index (0-100) into a specific decibel (dB) attenuation applied in the HAL or AudioFlinger.

#### Volume streams

Volume streams are legacy concepts used for volume management. They are still used by some SDK volume control APIs. For internal implementation, volume groups have replaced stream types but the mapping between legacy streams and volume groups still exists to help translation between APIs and system UI representation and internal volume control implementation in AudioService and APM.

### Product Strategies

**Audio Product Strategy** ([`product_strategy_t`](https://cs.android.com/android/platform/superproject/+/android-latest-release:system/media/audio/include/system/audio.h;q=product_strategy_t)) is a logical mapping that groups related Audio Attributes together. It represents a "Category of Audio" from the system's perspective. All use cases within this category will follow the same route given the same playback context.
The audio policy engine, which contains the basic routing rules, uses the product strategies as the main criteria to decide which sink device to choose.

Within a given strategy, audio attributes are organized in Attributes Groups mapping to a given volume group. So use cases belonging to the same routing strategy can be driven by different UI volume controls. Also, the same volume group can be present in different routing strategies.

By using these abstractions, the Android Framework can support diverse hardware topologies. A "Media" usage will automatically move from Speaker to Bluetooth without the app knowing about the hardware change, simply because the product strategy re-evaluates its "Best Device" and the volume group re-applies its "Speaker" vs. "A2DP" attenuation curves.

### Audio Ports

Audio Ports are the fundamental abstractions used by the Audio Policy Manager (APM) to represent every source and sink of audio in the system.

An **Audio Port** ([`audio_port`](https://cs.android.com/android/platform/superproject/+/android-latest-release:system/media/audio/include/system/audio.h;q=audio_port) / [`PolicyAudioPort`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/PolicyAudioPort.h)) is a logical entity that can either produce or consume audio. It defines its capabilities through **Audio Profiles** (combinations of sample rates, channel masks, and formats).

#### Variants of Audio Ports

There are two main variants of audio ports in the Android framework:

1. **Device Ports** ([`DeviceDescriptor`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/DeviceDescriptor.h)): Represent physical hardware entities like speakers, microphones, Bluetooth headsets, or USB devices. They are either "Sinks" (outputs) or "Sources" (inputs).
2. **Mix Ports** ([`IOProfile`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/IOProfile.h)): Represent the interface between AudioFlinger and the Audio HAL. These are essentially the "streams" that AudioFlinger can open.
   * An **Output Mix Port** is a source for the HAL (AudioFlinger writes to it).
   * An **Input Mix Port** is a sink for the HAL (AudioFlinger reads from it).

#### Audio Port Configurations ([`audio_port_config`](https://cs.android.com/android/platform/superproject/+/android-latest-release:system/media/audio/include/system/audio.h;q=audio_port_config))

A **Configuration** is a specific instance of a port with a chosen sample rate, format, and channel mask.

* **Creation**: Most source Mix Port Configs (AF output streams) are created at initialization time with default attributes. Mix Port Configs corresponding to direct output streams (no mixer) are created when an app request comes in when APM searches for a suitable profile that matches the app's requirements and "picks" the best matching.
* **Usage**: This configuration is passed to AudioFlinger to open a HAL stream (`openOutput` / `openInput`) or to create an audio patch.

### Audio Patches

The "[**Audio Patch**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioPatch.h)" is the glue that connects a **Mix Port Configuration** (the mixer thread in AudioFlinger) to a **Device Port Configuration** (the physical hardware).
Audio Patches can also directly connect source devices to sink devices if the audio HAL declares a route between them.

#### AudioPatch workflow

Creating and releasing audio patches is a multi-layered process that moves from high-level policy decisions to low-level hardware configuration.

##### The Trigger: Audio Policy Manager (APM)

The process starts when **APM** detects a change requiring a routing update (e.g., plugging in headphones, starting a call).

* **APM** calculates the new routing and calls `AudioPolicyClientInterface::createAudioPatch()`.
* **APS (AudioPolicyService)** receives this and queues it in the `AudioCommandThread` to avoid blocking the main policy logic.
* The `AudioCommandThread` eventually calls `AudioFlinger::createAudioPatch()`.

##### The Orchestrator: AudioFlinger PatchPanel

**AudioFlinger** receives the request and delegates it to its [**`PatchPanel`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audioflinger/PatchPanel.h) component. The `PatchPanel` determines if the patch is a "Hardware Patch" or a "Software Patch."

###### Hardware Patch (Direct HAL connection)

This occurs when the source and sink are on the same hardware module and the HAL supports patching.

* **Flow**: `PatchPanel` \-\> [`DeviceHalInterface::createAudioPatch()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudiohal/include/media/audiohal/DeviceHalInterface.h;q=createAudioPatch) \-\> **Audio HAL**.
* **Result**: The HAL handles the routing internally (e.g., connecting a hardware input directly to a speaker).

###### Software Patch (The "Bridge")

This occurs when the patch crosses different hardware modules (e.g., USB mic to Bluetooth headset) or involves a mix stream.

* **Flow**:
  1. `PatchPanel` opens a **Playback Thread** on the sink device.
  2. `PatchPanel` opens a **Capture Thread** on the source device.
  3. It creates a [**`PatchTrack`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audioflinger/Tracks.cpp;q=PatchTrack) (on the playback side) and a [**`PatchRecord`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audioflinger/Tracks.cpp;q=PatchRecord) (on the capture side) and connects their buffer providers back-to-back to bridge the data. The common buffer size is computed based on the least common multiplier of the HAL input and output streams period size.
* **Result**: Audio data is manually copied from the source thread to the sink thread in software.

##### The Executor: Audio HAL

For hardware patches, the **Audio HAL** receives the `createAudioPatch` command.

* The HAL implementation (vendor-specific) configures the actual audio DSP or hardware registers to route the audio.
* It returns a `hal_handle` back to `AudioFlinger`.

Since HAL patch IDs are scoped at the HAL module level, the APM also keeps track of the mapping between them and "global" handles unique IDs used
inside the audio framework.

#### Release Flow: Tearing it down

When the routing is no longer needed:

* **APM** calls `releaseAudioPatch(handle)`.
* **APS** queues the release command.
* **AudioFlinger::PatchPanel** identifies the handle:
  * **If Hardware**: It calls `hwDevice->releaseAudioPatch(hal_handle)`, telling the HAL to break the connection.
  * **If Software**: It closes the temporary Playback/Record threads and destroys the `PatchTrack` and `PatchRecord` that were bridging the data.

### Playback Use Case Priority and Routing Decisions

In a multitasking system like Android, multiple audio use cases (e.g., Music, Voice Call, Navigation, Notifications) can be active simultaneously. The Audio Policy Engine must reconcile these to decide which device "wins" for routing and how volume should be managed.

#### Definition of Priority

Priority is primarily defined by the order of **Product Strategies**. While OEMs can customize this, the typical priority order (from highest to lowest) is:

1. **`STRATEGY_PHONE`**: Voice calls (highest priority, overrides almost everything).
2. **`STRATEGY_ENFORCED_AUDIBLE`**: Mandatory sounds like the camera shutter (required by law in some regions).
3. **`STRATEGY_SONIFICATION`**: Alarms and ringtones.
4. **`STRATEGY_ACCESSIBILITY`**: Talkback and other accessibility services.
5. **`STRATEGY_SONIFICATION_RESPECTFUL`**: Notifications (designed to be less intrusive than ringtones).
6. **`STRATEGY_MEDIA`**: Music, Games, and general app audio.
7. **`STRATEGY_DTMF`**: Keypad tones.

NOTE: The default audio policy engine uses “legacy” product strategy enums and the priority is given directly by the enum value. The product strategy values used anywhere else outside of the default engine however are not tied to the priority.

#### How Active Use Cases are Taken Into Account

The Engine doesn't just look at the requested track; it looks at the state of the entire system via the **`AudioPolicyManagerObserver`**.

* **State Tracking**: APM tracks which strategies are "active" (have at least one track playing).
* **Highest Active Strategy**: The Engine often calculates the **Top Active Strategy**. For example, if both Music and a Voice Call are active, `STRATEGY_PHONE` is the top strategy.
* **Conflict Resolution**: When a shared resource (like the Primary HAL) is needed by multiple strategies, the top strategy's requirements (e.g., sample rate or device choice) take precedence.

## Audio Policy Data Structures

The [`services/audiopolicy/common/managerdefinitions`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/) directory contains the internal object model used by the Audio Policy Manager (APM) to represent the audio ecosystem. These classes often extend base classes from [`libaudiofoundation`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudiofoundation/include/media/AudioFoundation.h) to add policy-specific logic.

### AudioPort and AudioPortConfiguration

* **`AudioPort`** (from `libaudiofoundation`): The base data structure corresponding to an Audio Port (audio graph endpoint)

  * *Nature*: A **Passive Data Container**.
  * *Responsibility*: Defines what an audio port *is* (Name, Type, Role) and what it *can do* (list of supported `AudioProfiles`, gains, flags). It is designed to be **Parcelable**, meaning it can be sent across Binder to apps or other services.


* **`PolicyAudioPort`**: The policy-specific management class.

  * *Nature*: An **Active Management Wrapper**.
  * *Responsibility*: Adds "Policy Intelligence" to the base port.
  * *Relationship*: It does not inherit from `AudioPort` in a standard way; instead, classes like `IOProfile` and `DeviceDescriptor` **multiply inherit** from both.
  * *Key Differences*:
    * **Ownership**: `PolicyAudioPort` tracks which [`HwModule`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/HwModule.h) (HAL) it belongs to.
    * **Routing Awareness**: It maintains a list of [`AudioRoute`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioRoute.h) objects, knowing which other ports it can physically connect to.
    * **Active Logic**: It contains the methods for **matching and picking** profiles (e.g., `checkExactAudioProfile`, `pickAudioProfile`). While `AudioPort` just *has* the list of profiles, `PolicyAudioPort` knows how to *search* them to satisfy a track request.
    * **Unique ID Management**: It implements `HandleGenerator` to ensure every port in the policy world has a unique `audio_port_handle_t`.


* [**`PolicyAudioPortConfig`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/PolicyAudioPortConfig.h): Extends [`AudioPortConfig`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudiofoundation/include/media/AudioFoundation.h;q=AudioPortConfig). Represents a port instantiated with a specific, active configuration (gain, format, sampling rate).

### Device and Profile Descriptors

* **`DeviceDescriptor`**: Extends [`DeviceDescriptorBase`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudiofoundation/include/media/AudioFoundation.h;q=DeviceDescriptorBase). Represents a physical device (Speaker, BT, etc.).
  * *Role*: Tracks connection state, supported profiles, and preferred attributes. APM uses this to identify where audio can physically go.
* **`IOProfile`**: Represents a "Mix Port" exposed by the audio HAL.
  * *Role*: Defines the capabilities of a HAL stream (e.g., "this HAL supports 8-channel compressed offload").
* **`HwModule`**: Represents an Audio HAL module (Primary, USB, etc.).
  * *Role*: Acts as a container for all `IOProfiles` and `DeviceDescriptors` belonging to that HAL.

### Relationship with data structures in `libaudiofoundation`

In general (with a few exceptions) `libaudiofoundation` provides the "Passive" data structures that are shared across the entire audio framework (Client, AudioFlinger, and Policy). `managerdefinitions` provides the "Active" logic:

For instance:
* `libaudiofoundation::AudioPort` contains the list of `AudioProfiles` supported by an output or input profile.
* `managerdefinitions::IOProfile` contains policy specific info like the supported audio devices (routes) or implements behaviors like `getCompatibilityScore` to help select an output for a given AudioTrack client.
---
* `libaudiofoundation::DeviceDescriptorBase` stores device types and addresses.
* `managerdefinitions::DeviceDescriptor` contains the preferred audio configuration when using this device or behaviors like `importAudioPortAndPickAudioProfile'.
---
* `libaudiofoundation::AudioPortConfig` stores basic audio properties like format, sampling rate and channel masks.
* [**`SwAudioOutputDescriptor`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioOutputDescriptor.h;q=SwAudioOutputDescriptor) contains the list of AudioTrack clients,keeps track of playback activity or implements behaviors like opening or closing the HAL stream.
---

### Activity Tracking: The System's Memory

The [**`ActivityTracking`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioOutputDescriptor.h;l=41) class and its subclasses provide the mechanism for APM to track not just what is currently playing, but the recent history of audio activity. This is essential for preventing "choppy" transitions and managing complex mute/volume states.

#### The Base Class: `ActivityTracking`

* **Logic**: Uses a reference counter (`mActivityCount`) and a timestamp (`mStopTime`).
* **The "Recency" Feature**: The `isActive(inPastMs)` method allows APM to treat a stream as "still active" for a short window after it stops.

#### Subclass: [**`VolumeActivity`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioOutputDescriptor.h;q=VolumeActivity)

* **Role**: Tracks state for a specific **`VolumeSource`** (Volume Group ID) on a mixer thread.
* **Mute Counter**: Unlike a simple boolean, it uses a `mMuteCount`. Multiple policies (e.g., Do Not Disturb, System Mute, and App-specific mute) can all increment the count. The stream only unmutes when the count reaches zero.
* **Volume Tracking**: Stores the `mCurVolumeDb` currently applied to that group on that mixer.

#### Subclass: [**`RoutingActivity`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioOutputDescriptor.h;q=RoutingActivity)

* **Role**: Tracks state for a specific **`ProductStrategy`**.
* **Device Awareness**: Includes `mIsMutedByDevice`. If a strategy's preferred device becomes unavailable, the system can mute that strategy's contribution to the mixer without affecting other strategies (e.g., muting a notification that shouldn't play on a headset while the music continues).

#### How APM Uses Them

The `SwAudioOutputDescriptor` holds maps of these objects. When a track starts:

* APM identifies the **Strategy** and **Volume Group** for the track.
* It increments the `RoutingActivity` for that strategy.
* It increments the `VolumeActivity` for that volume source.
* If the activity count was zero, it may trigger an **Audio Patch** creation or a hardware "power-on" sequence.

* [**`AudioOutputDescriptor`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioOutputDescriptor.h): The base class for all output stream states.
  * *Common Features*: Tracks current volume, devices, and `ActivityTracking` state.
* **`SwAudioOutputDescriptor`**:
  * *Role*: Represents an **active output stream** driven by a software mixer in AudioFlinger.
  * *Client Tracking*:
    * Maintains a map of all clients ([**`TrackClientDescriptor`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/TrackClientDescriptor.h)) attached to this output.
    * Tracks **Active Clients** in a separate list (`mActiveClients`). A client is added here when it starts playing and removed when it stops.
  * *Activity Tracking*:
    * Uses **`VolumeActivity`** (indexed by `VolumeSource`) to track the combined volume, mute count, and stop time for each volume group.
    * Uses **`RoutingActivity`** (indexed by `product_strategy_t`) to track when a specific strategy is active on this output. This is crucial for managing device-specific muting.
* [**`HwAudioOutputDescriptor`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioOutputDescriptor.h;q=HwAudioOutputDescriptor):
  * *Role*: Represents a **hardware-to-hardware** audio path (e.g., FM Radio or an external hardware source routed directly to speakers).
  * *Purpose*: It is used when a [**`SourceClientDescriptor`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/TrackClientDescriptor.h;q=SourceClientDescriptor) (representing a physical audio source) is connected to a sink device via a hardware patch. Even though there is no software mixer, APM needs this descriptor to track the activity and manage the volume of the hardware link.

**NOTE: The HwAudioOutputDescriptor is not currently used and could be removed**

* [**`AudioInputDescriptor`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioInputDescriptor.h): Similar to the output descriptor but for capture streams.

### Client Descriptors

`TrackClientDescriptor` / [**`RecordClientDescriptor`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/common/managerdefinitions/include/AudioInputDescriptor.h;q=RecordClientDescriptor) correspond to `AudioTrack` or `AudioRecord` objects created by applications. These descriptors are maintained within the APM object model (via `managerdefinitions`).

* **Maintenance**: Lifecycle is managed by the APM's internal collections (`mOutputs`, `mInputs`).
* **Role**: **Routing and Volume Policy Logic**.
  * **Routing Decisions**: They store the `product_strategy_t` and `VolumeSource` assigned to the track.
  * **Activity Counting**: They drive the `ActivityTracking` logic (incrementing/decrementing counters) that decides when to power on/off audio hardware.
  * **Patch Tracking**: They keep track of which software or hardware patches are currently serving the client.

#### Why maintain separate client lists in APM and APS?

The separation is a classic example of **Separation of Concerns**:

**Security vs. Logic**: The `AudioPolicyManager` is designed to be a pure "Audio Engine." It shouldn't know about Binder tokens, system package managers, or complex Android-specific app states. It only cares about "Strategy X wants to go to Device Y." The `AudioPolicyService` handles the "Is App X *allowed* to use Strategy X?" part.
**Responsiveness**: APS needs to quickly react to system events (like an app moving to background) without always acquiring the complex routing mutex of the Manager. By having its own list, it can iterate through clients and signal AudioFlinger to silence them independently.
**Encapsulation**: If the audio framework were ported to a non-Android environment (e.g., a generic Linux system), the `AudioPolicyManager` could remain largely unchanged, while only the `AudioPolicyService` (the "System Integrator") would need to be rewritten to handle the new OS's security and notification model.

Summary of Client Data

| Data Point | Tracked in APS Client | Tracked in APM Descriptor |
| :---- |:---------------------:|:-------------------------:|
| **UID / PID** |          Yes          |     Yes (for routing)     |
| **AttributionSource** |   Yes (Binder only)   |            No             |
| **Silenced State** |    Yes (Security)     |            No             |
| **Product Strategy** |          Yes          |     Yes (Primary Key)     |
| **Activity Counters** |          No           |            Yes            |
| **Volume Source** |          No           |            Yes            |
| **Preferred Device** |          Yes          |          Yes          |

### Routing and Policy Containers

* **`AudioPatch`**: Represents a connection between one or more sources and one or more sinks (an edge of the audio graph).
  * *Role*: Tracks the active hardware or software "patches" currently established in the system.
* **`AudioRoute`**: Represents a valid connection path defined in the topology configuration.
  * *Role*: Used by APM to validate if a specific `IOProfile` can physically reach a specific `DeviceDescriptor`.
* **`AudioPolicyMix`**: Represents a dynamic policy registered by an app.
  * *Role*: Stores the mixing rules and the target output handle for intercepted audio.

### Class Diagram

```
classDiagram
    %% Base classes from libaudiofoundation
    class AudioPort {
        <<libaudiofoundation>>
    }
    class AudioPortConfig {
        <<libaudiofoundation>>
    }
    class DeviceDescriptorBase {
        <<libaudiofoundation>>
    }
    class AudioMix {
        <<media>>
    }

    %% Core Policy Abstractions
    class PolicyAudioPort {
        +getModule() HwModule
    }
    class PolicyAudioPortConfig {
    }

    AudioPort <|-- PolicyAudioPort : virtual
    AudioPortConfig <|-- PolicyAudioPortConfig : virtual

    %% Hardware Definition Classes
    class HwModule {
        -mOutputProfiles IOProfileVector
        -mInputProfiles IOProfileVector
        -mDeclaredDevices DeviceVector
        -mRoutes AudioRouteVector
    }

    class IOProfile {
        -mFlags audio_output_flags_t
    }
    class DeviceDescriptor {
        -mDeviceType audio_devices_t
        -mAddress String8
    }
    class AudioRoute {
        -mSources PolicyAudioPortVector
        -mSink PolicyAudioPort
    }

    PolicyAudioPort <|-- IOProfile
    PolicyAudioPort <|-- DeviceDescriptor
    PolicyAudioPortConfig <|-- DeviceDescriptor
    DeviceDescriptorBase <|-- DeviceDescriptor

    HwModule "1" *-- "*" IOProfile
    HwModule "1" *-- "*" DeviceDescriptor
    HwModule "1" *-- "*" AudioRoute

    %% Configuration Container
    class AudioPolicyConfig {
        -mHwModules HwModuleCollection
        -mAvailableOutputDevices DeviceVector
        -mAvailableInputDevices DeviceVector
        -mPolicyMixes AudioPolicyMixCollection
    }

    AudioPolicyConfig "1" *-- "*" HwModule
    AudioPolicyConfig "1" *-- "*" AudioPolicyMix

    %% Active Session/Stream Descriptors
    class AudioIODescriptorInterface {
        <<interface>>
    }

    class AudioOutputDescriptor {
        -mActiveClients TrackClientVector
        -mVolumeActivities VolumeActivities
        -mRoutingActivities RoutingActivities
    }

    class SwAudioOutputDescriptor {
        -mProfile IOProfile
        -mIoHandle audio_io_handle_t
    }

    class HwAudioOutputDescriptor {
        -mSource SourceClientDescriptor
    }

    AudioPortConfig <|-- AudioOutputDescriptor
    PolicyAudioPortConfig <|-- AudioOutputDescriptor
    AudioIODescriptorInterface <|-- AudioOutputDescriptor
    AudioOutputDescriptor <|-- SwAudioOutputDescriptor
    AudioOutputDescriptor <|-- HwAudioOutputDescriptor

    %% Client Classes
    class ClientDescriptor {
        -mPortId audio_port_handle_t
        -mUid uid_t
    }
    class TrackClientDescriptor {
        -mStream audio_stream_type_t
        -mStrategy product_strategy_t
    }
    class RecordClientDescriptor {
        -mSource audio_source_t
    }
    class SourceClientDescriptor {
        -mSwOutput SwAudioOutputDescriptor
    }

    ClientDescriptor <|-- TrackClientDescriptor
    ClientDescriptor <|-- RecordClientDescriptor
    TrackClientDescriptor <|-- SourceClientDescriptor

    AudioOutputDescriptor "1" *-- "*" TrackClientDescriptor : tracks activity

    %% Dynamic Policy
    class AudioPolicyMix {
        -mOutput SwAudioOutputDescriptor
    }
    AudioMix <|-- AudioPolicyMix
```

## Dynamic Audio Policies

Dynamic Audio Policies allow applications (typically system apps or those with specialized permissions like `MODIFY_AUDIO_ROUTING`) to define routing rules at runtime. Unlike the static AIDL configuration, these are flexible and can be registered/unregistered on the fly.

### Audio Mixes and Mixing Rules

A **Dynamic Policy** consists of one or more [**Audio Mixes**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudioclient/include/media/AudioPolicy.h;q=AudioMix) (`AudioMix`). Each mix is defined by:

* [**Mixing Rules**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudioclient/include/media/AudioPolicy.h;q=AudioMixMatchCriterion) (`AudioMixMatchCriterion`): A set of criteria used to "intercept" audio. Rules can be:
  * **MATCH**: Intercept audio that matches a specific `UID`, `Usage` (e.g., Media), or `SessionID`.
  * **EXCLUDE**: Specifically do *not* intercept audio matching these criteria.
* **Mix Type**:
  * **`MIX_TYPE_PLAYERS`**: Intercepts (receive) audio being played (output).
  * **`MIX_TYPE_RECORDERS`**: Intercepts (inject) audio being recorded (input).

### Mix Route Flags (The "Where")

The `mRouteFlags` define what happens to the audio once it is intercepted:

* **`RENDER` (`MIX_ROUTE_FLAG_RENDER`)**:
  * The audio is routed to a physical device (e.g., a specific remote speaker).
  * The mix is associated with a specific hardware address.
* **`LOOP_BACK` (`MIX_ROUTE_FLAG_LOOP_BACK`)**:
  * The audio is "redirected" back to the application that registered the policy.
  * Instead of playing on a speaker, the audio data is sent to a virtual input stream that the app can read (e.g., for screen recording or Auto projection).
* **`LOOP_BACK_RENDER` (`MIX_ROUTE_FLAG_LOOP_BACK_AND_RENDER`)**:
  * A combination of both: the audio is played on the physical device **and** a copy is sent back to the app via loopback.

### Primary vs. Secondary Mixes

The APM considers two categories of audio mixes resulting from the registration of a dynamic policy depending on its flags:

* **Primary Mix**:
  * Created for mixes with flag `MIX_ROUTE_FLAG_LOOP_BACK` or `MIX_ROUTE_FLAG_RENDER`
  * A mix that **replaces** the default routing.
  * If a track matches a Primary Mix rule, it is routed *only* to that mix's output handle.
  * This is used for total redirection (e.g., sending all audio to a virtual display).
* **Secondary Mixes**:
  * Created for mixes with flag `MIX_ROUTE_FLAG_LOOP_BACK_AND_RENDER`
  * Mixes that receive a **copy** of the audio in parallel with the primary routing.
  * A single track can be routed to one primary output and multiple secondary outputs simultaneously.
  * This is commonly used for features like "System Audio Capture" for recording or streaming.

### Integration into Routing Decisions

Dynamic policies have very high priority in the APM logic (`getOutputForAttrInt`):

1. **Before Engine Query**: APM first checks the `mPolicyMixes` collection.
2. **Rule Matching**: It iterates through all registered mixes to see if the track's UID, Usage, or Session matches any criteria.
3. **Result**:
   * If a **Primary Mix** matches: APM returns that mix's output handle immediately, bypassing the standard Engine routing logic.
   * If **Secondary Mixes** match: APM proceeds with normal routing but adds the handles of the secondary mixes to the `secondaryOutputs` list.
4. **AudioFlinger Execution**: AudioFlinger receives the primary handle and the list of secondary handles. It ensures that the audio data is written to all associated mixer threads.

### Remote Submix HAL and Dynamic Policy Infrastructure

The **Remote Submix HAL** (`r_submix`) is the virtual hardware foundation that enables loopback-based dynamic audio policies (like screen recording, screen mirroring, or Auto projected mode).

#### The Role of Remote Submix

The `r_submix` HAL acts as a **virtual pipe**. It provides a symmetric pair of devices:

* **`AUDIO_DEVICE_OUT_REMOTE_SUBMIX`**: A virtual speaker where AudioFlinger writes audio data.
* **`AUDIO_DEVICE_IN_REMOTE_SUBMIX`**: A virtual microphone where an application can read the same audio data.

The data written to the "Out" side is buffered and immediately made available to the "In" side.

#### Infrastructure: The "Pipe" Addressing

To support multiple simultaneous dynamic policies (e.g., recording two different apps separately), the system uses **Addressing**:

* When a dynamic policy is registered, it is assigned a unique string address (e.g., `"0"`, `"1"`, etc.).
* This address acts as the "key" to connect a specific playback mixer to a specific capture stream. Only an `AudioRecord` using address `"0"` will hear the audio written to the `AudioTrack` routed to submix output `"0"`.

### Workflow: Creating the Interception Path

The flow described here is for a playback interception mix (`MIX_TYPE_PLAYERS` and `MIX_ROUTE_FLAG_LOOP_BACK`).  The flow is symmetric for a capture injection mix.

#### Mixer Creation

* **Policy Registration**: An app registers an `AudioPolicy` with a `LOOP_BACK` mix.
* **Mixer Allocation**: APM sees the match and identifies that it needs a `r_submix` input and connects a `AUDIO_DEVICE_IN_REMOTE_SUBMIX` with the mix address by calling setDeviceConnectionStateInt.
* **Opening Output**: APM calls `AudioFlinger::openInput()` using the `r_submix` module and the unique address. AudioFlinger creates a new `RecordThread` (Mixer) dedicated to this virtual pipe.

#### Injection/Capture Side

1. **AudioRecord Creation**: The app that registered the policy creates an `AudioRecord` (or `MediaProjection` does this internally).
2. **Matching**: APM sees the `AudioRecord` request for `AUDIO_SOURCE_REMOTE_SUBMIX` actually starting (startInput) with the same address, it connects a `AUDIO_DEVICE_OUT_REMOTE_SUBMIX` with the mix address by calling setDeviceConnectionStateInt.
3. **Opening Output**: APM calls `AudioFlinger::openOutput()` on the `r_submix` module. This creates a `PlaybackThread` that writes to the virtual "Speaker" side of the pipe.
4. **Track Interception**: the routing reevaluation in setDeviceConnectionStateInt detects tracks matching the audio mixing rules and invalidates them. The track will be connected to the newly created mixer when recreated (see below).

#### Track Attachment

1. **Creation:** when getOutputForAttr is called, the registered mixes are parsed and if a match for primary mix is found, the client is attached to this mix.
2. **Routing**: APM returns the handle of the new submix mixer to the client.
3. **Attachment**: The client's audio data is now written into the submix mixer instead of the physical speaker mixer.

#### Implementation of the Loopback

* **Shared Memory**: The `r_submix` HAL implementation (at the library level) uses a shared buffer (often a `MonoPipe` or similar structure) to move data between the playback and capture sides.
* **Synchronization**: The HAL ensures that if the playback side is faster than the capture side, the data is buffered (up to a limit), and if the capture side is faster, it receives silence (the implementation will however wait for an acceptable amount of time for the underrun to clear before returning silence).

## Hardware Audio Sources

A **Hardware Audio Source** represents an audio stream where the source is a physical hardware device (e.g., FM Radio tuner, HDMI-In, or a Cellular Modem) rather than an application-level `AudioTrack`.

### Purpose and Tracking

Hardware sources allow the `AudioPolicyManager` (APM) to manage "physical" audio flows with the same logic used for apps.

* **Descriptor**: Represented by `SourceClientDescriptor` (a subclass of `TrackClientDescriptor`).
* **Collection**: APM tracks all active hardware sources in the `mAudioSources` map.
* **Activity**: Even though no app is "writing" data, the system treats these as active clients to prevent the CPU from sleeping and to apply routing/volume rules.

### Control APIs ([`startAudioSource`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=startAudioSource) / [`stopAudioSource`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyInterfaceImpl.cpp;q=stopAudioSource))

Applications with the `MODIFY_AUDIO_SETTINGS` permission can manually trigger these hardware flows.

* **`startAudioSource`**:

  Takes a `struct audio_port_config` (the source device) and `audio_attributes_t` (the use case).

  * APM selects a "Sink Device" based on the attributes (e.g., if attributes are `USAGE_MEDIA`, it might pick the Speaker).
  * It creates an **Audio Patch** between the source and sink.
* **`stopAudioSource`**: Tears down the patch and removes the client descriptor.

### Usage in Call Routing

Internal system components use the same mechanism. For example, `mCallRxSourceClient` is a hardware source created when a phone call starts:

* **Source**: `AUDIO_DEVICE_IN_TELEPHONY_RX`.
* **Sink**: The user's active device (Earpiece/BT/Speaker).
* **Volume**: Since it's tracked as a "client," the system can apply the "Voice Call" volume group curves to this hardware-to-hardware bridge.

### Routing and Bridging Modes

When a hardware source is started, APM decides how to "move" the data:

* **Software Bridge (SW Bridge)**: If the source and sink are on different HAL modules (or require processing), APM routes the source to a specialized mixer thread in `AudioFlinger`. The mixer reads from the hardware and writes to the sink.
* **Hardware Bridge (HW Bridge)**: If both are on the same HAL and supported, APM instructs the HAL to create a direct internal connection (`IDevice::createAudioPatch`). This can highly power-efficient if the patch is implemented by the audio DSP.

### Volume Control Logic

The `SourceClientDescriptor::portForVolume()` method determines how volume is applied:

* **SW Volume**: If using an SW bridge, volume is applied by the `AudioFlinger` mixer thread.
* **HW Volume**: If the source device has a **Gain Controller** (e.g., a hardware amp on the HDMI input), APM will skip the software mixer and send `set_port_config` commands directly to the HAL to adjust the physical hardware gain.

```
sequenceDiagram
    participant API as AudioManager API
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager
    participant AF as AudioFlinger
    participant HAL as Audio HAL

    API->>APS: startAudioSource(SourceDevice, Attr)
    APS->>APM: startAudioSource(SourceDevice, Attr)
    Note over APM: 1. Create SourceClientDescriptor<br/>2. Find Best Sink (getOutputDevicesForAttributes)

    alt HW Bridge Possible
        APM->>APS: createAudioPatch(Source -> Sink)
        APS->>AF: createAudioPatch()
        AF->>HAL: IDevice::createAudioPatch()
    else SW Bridge Required
        APM->>APM: openOutput() / Re-use Mixer
        APM->>APS: createAudioPatch(Source -> Mixer)
        APM->>APS: createAudioPatch(Mixer -> Sink)
        Note right of AF: Mixer moves data in RAM
    end

    APM-->>APS: portId (Handle)
    APS-->>API: portId
```

## Audio Policy Manager (APM) to AudioFlinger (AF) Interactions

The interaction between `AudioPolicyManager` (APM) and `AudioFlinger` (AF) is a classic separation of concerns: APM is the "Decision Maker" and AF is the "Executor." They communicate through the `AudioPolicyService` (APS) via a set of well-defined interfaces.

### Core Architecture

1. **AudioPolicyManager (APM)**: Acts as the brain. It tracks device connections, phone state, and app requests to decide how audio should be routed and what volume levels to use.
2. **AudioFlinger (AF)**: Acts as the muscle. It manages the actual audio hardware (HAL), creates mixer threads, and processes the raw audio data.
3. **AudioPolicyService (APS)**: Acts as the bridge. It hosts the APM and implements the `AudioPolicyClientInterface`, which the APM uses to send commands to the rest of the system.

### Key Interaction Patterns

#### **Command Flow: APM to AF (The "Execution")**

When APM makes a decision (e.g., "Route music to Bluetooth"), it doesn't call AF directly. Instead, it calls methods on its `AudioPolicyClientInterface`.

* **Synchronous Calls**: Some calls go directly to AF via Binder.
  * *Example*: `loadHwModule()`, `openOutput()`, and `openInput()` call `IAudioFlinger` immediately to interface with the Audio HAL.
* **Asynchronous Commands (`AudioCommandThread`)**: To avoid blocking the policy logic, many commands are queued in APS's `AudioCommandThread`.
  * *Example*: `setPortsVolume()`, `createAudioPatch()`.
  * The `AudioCommandThread` eventually calls `AudioSystem` or `IAudioFlinger` to apply the changes.

#### **Decision Flow: AF to APM (The "Query")**

When an app starts playing audio, the request flows through AF to APM to get a "Policy Decision."

* An app calls `AudioTrack::createTrack()`, which triggers a request to `AudioPolicyService::getOutputForAttr()`.
* APS asks APM: "Given these attributes (e.g., Music, Speaker), what output should I use?"
* APM returns an `audio_io_handle_t` (a handle to a specific AF mixer thread). The output stream and mixer can also be created by the APM at this time if needed.
* AF then uses this handle to attach the app's track to the correct mixer.

#### **Routing & Patches**

Android uses "Audio Patches" to connect sources (like a stream) to sinks (like a speaker).

* **APM** decides when a patch is needed (e.g., when headphones are plugged in).
* **APS** receives the `createAudioPatch()` request from APM and queues it.
* **AF** receives the command and tells the Audio HAL to establish the physical or virtual connection.

#### **Volume Management**

* **APM** tracks volume "indices" (e.g., 0-15) for different volume groups and devices. It calculates the resulting dB/float value based on curve tables.
* **AF** receives these float values and applies them to the software mixer or tells the HAL to adjust the hardware gain.

# Audio Policy Engine

## Overview

The engine implements “static” audio routing and volume rules. The relationship between the **Audio Policy Manager (APM)** and the **Engine** is a strict separation between **State Management** and **Decision Logic**.
When given a set of playback or capture attributes, the engine role is to return the sink or source device that should be used for this particular set of attributes and in the current context.
The context is pushed by the APM via the [**`EngineInterface`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/engine/interface/EngineInterface.h) and pulled from the APM via the [**`AudioPolicyManagerObserver`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/engine/interface/AudioPolicyManagerObserver.h). The context consists mainly of:

- Connected devices
- Available output and input streams
- Call state
- Overrides (e.g. preferred route for a given strategy)

Two distinct versions of the policy engine are available, allowing manufacturers to choose between a standard, fast implementation and a highly flexible, rule-based one.

## Key concepts

Product Strategies and Volume Groups are high-level abstractions used by the Audio Policy Engine to decouple audio routing and volume logic from legacy stream types.

| Concept | Defined By | Contains | Key Function |
| :---- | :---- | :---- | :---- |
| **Product Strategy** | `AttributesGroup` | Audio Attributes \+ Volume Group | Decides **WHERE** audio goes (Routing). |
| **Volume Group** | `VolumeCurves` | Index Range \+ Device Curves | Decides **HOW LOUD** audio is (Volume). |

Separating these allow OEMs to have different routing policies for the same volume group, or share the same routing strategy across multiple volume groups, providing extreme flexibility for different form factors (Phone, Tablet, Car, TV).

### Product Strategies (`ProductStrategy`)

A [**Product Strategy**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/engine/common/include/ProductStrategy.h) defines a routing policy for a set of audio attributes.

* **Loaded from AIDL config** in AudioHalProductStrategy or **hardcoded** in EngineDefaultConfig.h
* **Composition**: Each `<ProductStrategy>` contains one or more `<AttributesGroup>` elements.
* **Attributes Group**:
  * Links a set of **Audio Attributes** (Usage, Content Type, Flags, Tags) to a **Volume Group**.
  * May also include a legacy `streamType` for backward compatibility.
* **Role**: When APM needs to route audio, it asks the Engine for the strategy matching the caller's attributes. The strategy then dictates which devices are preferred.

### Volume Groups (`VolumeGroup`)

A [**Volume Group**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/engine/common/include/VolumeGroup.h) defines the volume constraints and curves for a set of strategies.

* **Loaded from AIDL config** `AudioHalVolumeGroup`.
* **Composition**:
  * **Index Range**: Defines `indexMin` and `indexMax` (e.g., 0-25 for music, 1-7 for voice calls).
  * **Volume Curves**: A set of `<volume>` elements, each defining a curve for a specific **Device Category** (e.g., `DEVICE_CATEGORY_SPEAKER`, `DEVICE_CATEGORY_HEADSET`).
* **Role**: It provides the mathematical mapping from a UI volume index to the actual attenuation (in millibels) applied to the hardware or mixer.

### Relationship and Mapping

The two concepts are linked via the `AttributesGroup` within a Product Strategy:

1. **Selection**: When an application plays audio with a specific `Usage` (e.g., `AUDIO_USAGE_MEDIA`), the Engine finds the **Product Strategy** that contains an `AttributesGroup` matching that usage (e.g., `STRATEGY_MEDIA`).
2. **Volume Linking**: That same `AttributesGroup` points to a specific **Volume Group** (e.g., `volumeGroup="music"`).
3. **Unified Control**: This means all audio attributes under the same `AttributesGroup` (and potentially multiple groups under the same Strategy) will share the same volume slider and attenuation curves.

The Engine uses the `attributes[]` list within each `AudioHalAttributesGroup` to match a track's request:

* A client (e.g., Media Player) provides `AudioAttributes` (e.g., `USAGE_MEDIA`).
* The Engine searches through all `AudioHalProductStrategy` objects.
* Inside each strategy, it looks for an `AudioHalAttributesGroup` whose `attributes[]` list contains a match for the client's request.
* Once matched, the track is assigned that strategy's ID and the associated `volumeGroupName`.

## The Default Engine (`enginedefault`)

The Default Engine is the standard implementation used in most phone form factor devices.

* **Implementation**: Routing rules are **hardcoded in C++**  but the definition of the product strategies can be overridden by the OEMs via the `audio_policy_engine_configuration.xml` file or the AIDL equivalent.
* **Routing Logic**: It uses procedural "if-else" logic to prioritize devices based on the current system state:
1. Explicit Routing (Client-requested device).
2. Strategy-based Routing (Hardcoded preferences: BT \> Headphone \> Speaker).
3. Fallback Routing.
* **Execution**: When `getOutputDevicesForAttributes()` is called, the engine runs through a predefined sequence of checks (e.g., checking for Bluetooth A2DP, then Wired Headset, then falling back to Speaker) based on the `ProductStrategy` to which the supplied audio attributes belong.
* **Characteristics**:
  * **High Performance**: Minimal overhead since rules are compiled code.
  * **Static**: Modifying routing behavior requires changing the C++ source and recompiling the `libaudiopolicyenginedefault.so` library.

## The Configurable Engine (`engineconfigurable`)

The Configurable Engine is designed for complex platforms like Android Automotive, where routing rules can be highly dynamic and numerous.

* **Implementation**: Routing rules are **externalized** using the **Parameter Framework (PFW)**. The criteria  (e.g., \`TelephonyState\`, \`BluetoothScoState\`) used by the PFW for routing decisions are loaded from the audio policy engine configuration HAL.
* **Routing Logic**: It uses a declarative, rule-based matching system. Rules are defined in \`Parameter Framework\` XML files or the AudioHalEngineConfig provided by the AIDL configuration HAL. This allows OEMs to define extremely complex routing logic (e.g., "If in Call AND BT is on AND Car Dock is connected, route to Car Speakers") without modifying the core C++ code.

* **Execution**:
  1. The C++ engine maps Android system states (e.g., `PhoneState`, `DeviceConnection`) into "Criteria".
  2. These criteria are passed to the Parameter Framework.
  3. The PFW evaluates these against a configuration tree containing "Configurations" and "Settings".
  4. The PFW returns the "Parameter" values (the chosen device or volume curve) to the engine.
* **Characteristics**:
  * **High Flexibility**: Routing rules can be modified or extended by updating XML files without touching the C++ code.
  * **Complexity**: Requires the Parameter Framework and management of complex rule sets.

## Summary of Routing Rule Implementation

| Feature | Default Engine | Configurable Engine |
| :---- | :---- | :---- |
| **Logic Type** | Procedural (Compiled) | Declarative (XML-based) |
| **Rule Source** | `services/audiopolicy/enginedefault/src/Engine.cpp` | XML Configuration via Parameter Framework |
| **Ease of Change** | Low (Requires C++ build) | High (XML configuration) |
| **Common Use Case** | Standard Android Phones/Tablets | Automotive, TVs, Custom Applications |

## Interface between Engine and APM

### Respective Roles

#### **Audio Policy Manager (APM) \- The Orchestrator**

* **Maintains State**: Keeps track of connected devices, active streams, phone state (idle, in-call), and user-forced configurations (e.g., "force speaker").
* **External Interface**: Handles all Binder calls from the `AudioPolicyService`.
* **Execution**: Once a routing or volume decision is made, APM is responsible for calling AudioFlinger to open streams, create patches, or set volumes.
* **Resource Management**: Manages the lifecycle of `IOProfiles`, `DeviceDescriptors`, and active `AudioOutputDescriptor` objects.

#### **Engine \- The Decision Maker**

* **Routing Logic**: Encapsulates the complex rules that determine which device should be used for a given `audio_attributes_t` (e.g., Media goes to Bluetooth, Notifications go to Speaker).
* **Volume Curves**: Determines which volume curve (mathematical mapping of index to DB) should be used for a given volume group.
* **Strategy Selection**: Maps high-level "Product Strategies" (e.g., `STRATEGY_MEDIA`) to specific sets of attributes.

### The Interface: `EngineInterface.h`

The communication between APM and the Engine is handled via two primary interfaces:

**`EngineInterface` (APM \-\> Engine)**: Methods used by APM to request decisions or notify the Engine of state changes:

`getOutputDevicesForAttributes()`: The most critical call. APM asks "Where should I play this media stream?"
`getInputDeviceForAttributes()`: Asks for the best input device for a given recording session.
`getVolumeCurvesForAttributes()`: Retrieves the correct volume math for a stream.
`setPhoneState()` / `setDevicesRoleForStrategy()`: Notifies the engine of state changes that might affect future routing decisions.

**`AudioPolicyManagerObserver` (Engine \-\> APM)**: Since the Engine needs to know what devices and outputs are currently available to make a valid decision, it uses an observer to "peek" into APM’s internal state without owning it:

`getAvailableOutputDevices()`: Returns the list of currently connected physical output devices.
`getOutputs()`: Returns the collection of currently opened mixer threads in AudioFlinger.

# Audio Policy Configuration

## Overview

In modern Android versions (Android 14+), the legacy XML-based audio policy configuration is replaced by an AIDL-based interface. This allows the Audio HAL to dynamically provide its capabilities to the APM using structured data.

The configuration data provides information in two main domains:

* The  audio “topology” provided by the audio system (drivers, DSP and hardware) below the HAL. This includes
  * The list of hardware “modules” representing independent audio islands or sound cards
  * For each module:
    * The supported sink and source devices, whether they are attached or not
    * The possible output and input streams the framework can open at the audio HAL
    * The supported routes between streams and devices and between devices
* The engine configuration:
  * List of product strategies and their definitions
  * The list of volume groups and associated volume curves
  * For the configurable engine the list of routing criteria

## Configuration Flow

* **HAL Start**: The Audio HAL service starts and identifies its hardware modules.
* **Capability Export**: `AudioPolicyService` calls the HAL to retrieve the `AudioPolicyConfig`.
* **APM Model Build**: APM iterates through audio HW modules, creating `HwModule` objects and `IOProfile`s (Mix Ports) in memory.
* **Engine Config**: The selected Engine (Default or Configurable) is initialized with its routing rules.
* **Runtime Update**: As devices are connected, the HAL updates the `AudioPort` profiles, and the Engine invalidates its routing cache to move active tracks to the newly optimal paths.

## Audio Topology Configuration Data

Upon initialization, the Audio Policy Manager (APM) queries the AIDL HAL (or parses the `audio_policy_configuration.xml` in older Android versions) to build a detailed hierarchical model of the device's audio capabilities. This data is primarily held in the `AudioPolicyConfig` class.

### AudioPolicyConfig (Top Level)

The root container that holds all information about the audio system.

* **HwModules**: A collection of `HwModule` objects representing different HALs (e.g., "primary", "a2dp", "usb").
* **Default Output Device**: The fallback device used when no other routing rules match.
* **Surround Formats**: Global settings for surround sound support.

### HwModule (The HAL Module)

Represents a specific hardware abstraction layer library.

* **Name**: (e.g., "primary", "usb", "r\_submix").
* **Mix Ports (`IOProfile`)**: A list of all stream types supported by this HAL. Each `IOProfile` contains:
  * **Audio Profiles**: Supported sample rates, formats, and channel masks.
  * **Flags**: Capabilities like `AUDIO_OUTPUT_FLAG_DIRECT`, `AUDIO_OUTPUT_FLAG_COMPRESS_OFFLOAD`, or `AUDIO_INPUT_FLAG_FAST`.
* **Device Ports (`DeviceDescriptor`)**: A list of physical devices attached to this module.
  * Includes device type (e.g., `AUDIO_DEVICE_OUT_SPEAKER`), address, and supported audio profiles.
* **Audio Routes (`AudioRoute`)**: A map of allowed connections within the module.
  * Defines which **Mix Ports** can be connected to which **Device Ports**. This is critical for APM to know if a requested stream can physically reach a specific device.

### Audio Ports & Profiles (The Leaves)

At the lowest level, every port (Mix or Device) contains **Audio Profiles** (`AudioProfile`).

#### The Concept of Dynamic Audio Profiles

A "Dynamic" profile is one where the hardware capabilities are not fixed but depend on the connected peripheral (e.g., an HDMI sink or a USB DAC).

* **Initialization**: At boot, the HAL may declare ports with "empty" or "full dynamic" profiles.
* **Discovery**: When a device is connected, APM calls `IDevice::getAudioPort`.
* **Population**: The HAL returns the actual supported `AudioProfile` list for that specific peripheral. APM then uses `AudioPort::importAudioPort()` to update the `DeviceDescriptor` with the actual hardware capabilities.
* **Usage**: when an output or input with at least a partial or fully dynamic `AudioProfile` is opened and routed to this device, `updateAudioProfiles` is called
* to update the corresponding `IOProfile`.

### How this data is used by APM

- **Validation**: When an app requests an `AudioTrack` with specific parameters (e.g., 96kHz FLAC), APM scans the `IOProfiles` across all `HwModules` to find a "compatible" match.
- **Routing Decisions**: When a device is connected, APM uses the `AudioRoutes` to see which active streams can be moved to that device. If a direct route exists in the configuration, APM can attempt a **Hardware Patch**.
- **Software Bridging**: If APM needs to connect a source on `Module A` to a sink on `Module B`, it sees that no `AudioRoute` exists between them in the static config. It then decides to create a **Software Patch** (bridge) via AudioFlinger.

This structured data allows APM to act as a generic policy engine that can adapt to widely different hardware architectures simply by reading a different configuration file.

## Engine Configuration Data

In the AIDL-based configuration, the **Audio Policy Engine** rules are no longer hardcoded or solely XML-based. The Audio HAL provides a structured `AudioHalEngineConfig` that defines how high-level `AudioAttributes` map to hardware-level strategies and volume groups.

### Hierarchy of Strategy Description

The configuration is built on a nested hierarchy that maps "what the app wants" (Usage) to "how the system handles it" (Strategy/Volume).

| Structure                      | Key Fields                                       | Purpose |
|:-------------------------------|:-------------------------------------------------| :---- |
| [**`AudioHalEngineConfig`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:hardware/interfaces/audio/aidl/android/hardware/audio/common/AudioHalEngineConfig.aidl)     | `productStrategies[]`, `volumeGroups[]`          | The root container for all engine logic. |
| [**`AudioHalProductStrategy`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:hardware/interfaces/audio/aidl/android/hardware/audio/common/AudioHalProductStrategy.aidl)  | `id`, `attributesGroups[]`                       | Defines a single routing strategy (e.g., MEDIA, PHONE, SYSTEM). |
| [**`AudioHalAttributesGroup`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:hardware/interfaces/audio/aidl/android/hardware/audio/common/AudioHalAttributesGroup.aidl)  | `streamType`, `volumeGroupName`, `attributes[]`  | Groups specific `AudioAttributes` and links them to a Volume Group and Legacy Stream Type. |
| [**`AudioHalVolumeGroup`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:hardware/interfaces/audio/aidl/android/hardware/audio/common/AudioHalVolumeGroup.aidl)      | `name`, `indexMin`, `indexMax`, `volumeCurves[]` | Defines the volume range and dB attenuation curves for a group of attributes. |

### Volume Curve Definition

Instead of fixed tables, the HAL provides dynamic points for volume curves via [**`AudioHalVolumeCurve`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:hardware/interfaces/audio/aidl/android/hardware/audio/common/AudioHalVolumeCurve.aidl).

* **Device Categories**: Curves are defined per category (e.g., \`SPEAKER\`, \`HEADSET\`, \`EARPIECE\`).
* **Curve Points**: Each curve is a list of \`(index, attenuationMb)\` pairs.
  * `index`: A percentage or raw value (0-100).
  * `attenuationMb`: Attenuation in millibels (e.g., \-6000 for \-60dB).
* **Interpolation**: The Engine performs linear interpolation between these points to calculate the exact gain for a specific volume index.

### Default vs. Configurable Engine Behavior

* **Default Engine**: Parses the AIDL structures and populates the legacy strategy definitions.
* **Configurable Engine (PFW)**: Can use the AIDL data to populate its "Parameter Framework" domains. It allows the HAL to effectively "program" the PFW's internal criteria and routing matrices at boot time.

# Detailed scenarios and sequence diagrams

The following diagrams illustrate the interactions between the Client, AudioFlinger, and the Audio Policy Manager for common audio use cases.

## Playback (AudioTrack)

### Track Creation

The creation of an `AudioTrack` involves a complex negotiation between the application, the AudioFlinger service, and the Audio Policy Manager to ensure the audio is routed to the correct hardware with optimal settings.
Step 1: Client Initialization ([`AudioTrack.cpp`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudioclient/AudioTrack.cpp))

* The application creates an `AudioTrack` object, providing `AudioAttributes`, `AudioConfig` (format, rate, etc.), and `flags`.
* [`AudioTrack::set()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudioclient/AudioTrack.cpp;q=AudioTrack::set) is called, which internally calls [`createTrack_l()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/media/libaudioclient/AudioTrack.cpp;q=createTrack_l).
* The client sends a Binder request to **AudioFlinger** to create the track.

Step 2: AudioFlinger Request ([`AudioFlinger.cpp`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audioflinger/AudioFlinger.cpp))

* [`AudioFlinger::createTrack()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audioflinger/AudioFlinger.cpp;q=createTrack) receives the request.
* Before creating the mixer track, it must know *which* mixer thread to use. It calls **AudioPolicyService::getOutputForAttr()**.

Step 3: Audio Policy Manager Decision ([`AudioPolicyManager.cpp`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp))
This is where the "intelligence" happens. The APM performs the following logic in [`getOutputForAttrInt()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=getOutputForAttrInt) and [`getOutputForDevices()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=getOutputForDevices):

#### Security and system reserved use cases

This process happens in APS and consists in verifying that the requested playback is allowed.

* **Check system reserved AudioAttributes**:
  * Use of vendor tags
  * Bypass DnD interruption policy
  * Play ultrasounds…
* **Check privileged permissions for:**
  * Injecting audio to dynamic audio policy mixes
  * Play audio to telephony uplink.

#### Track routing logic in getOutputForAttr

Selecting the route for a new `AudioTrack` is a hierarchical decision process that considers dynamic rules, connected devices and hardware capabilities. The entry point for this process is AudioPolicyManager::getOutputForAttr().

##### Interception and Dynamic Policies

1. **Dynamic Policy Check**: APM checks if any registered `AudioMix` rules match the track's UID or Usage.
   * **Primary Mix Match**: The track is immediately routed to the mix's destination, bypassing standard routing.
   * **Secondary Mix Match**: The track is marked for duplication to the mix's destination in addition to its primary route:
       The AF will attach the track to the mixer identified by the `audio_io_handle_t` returned by `getOutputForAttr` as usual and
   in addition it will create an additional track on the mixer identified as the secondary mix `audio_io_handle_t` and duplicate the track audio to this secondary track.

##### Device Selection

If no dynamic policy matches, APM asks the Engine for the "Best Device" for the track's strategy.

* APM asks the **Engine**: `getOutputDevicesForAttributes()`.
  * The **Engine** maps the `AudioAttributes` (e.g., `USAGE_MEDIA`) to a **Product Strategy** (e.g., `STRATEGY_MEDIA`).
  * The APM also maps the strategy to a legacy `audio_stream_type_t` (e.g., `STREAM_MUSIC`).

* The Engine looks at current state (Bluetooth connected? Headphones in?) and returns the **best physical device** (e.g., `AUDIO_DEVICE_OUT_WIRED_HEADPHONE`).

##### Detailed IO Profile Selection Logic

The selection of an `IOProfile` (Mix Port) is based on a **Compatibility Score** calculated by checking several criteria in order:

* **Device Support**: The profile must explicitly support the target device selected by the Engine. APM checks if the device is in the profile's `mSupportedDevices` list.
* **Flag Matching (`getFlagsCompatibleScore`)**:
  * **Mandatory Flags**: Certain flags *must* match exactly. For playback, these are `AUDIO_OUTPUT_FLAG_DIRECT`, `AUDIO_OUTPUT_FLAG_HW_AV_SYNC`, and `AUDIO_OUTPUT_FLAG_MMAP_NOIRQ`. If a track requests one of these and the profile doesn't have it (or vice versa), it is a `NO_MATCH`.
  * **Optional Flags**: Other flags like `DEEP_BUFFER` or `FAST` are used to prefer one profile over another but aren't always mandatory for a basic match.
* **Config Matching (`getCompatibilityScore`)**:
  * **Sampling Rate, Format, and Channel Mask**: APM compares the track's requested config against the `AudioProfiles` supported by the `IOProfile`.
  * **Exact Match**: For `MMAP` or `BIT_PERFECT` requests, the configuration must be an **exact match** in the XML (`checkIdenticalAudioProfile`).
  * **Direct/Offload**: For direct outputs, APM typically requires an exact match of the format and sampling rate to ensure the HAL can handle the stream without software processing.
  * **Standard Mixer**: For standard PCM playback, APM is more flexible as AudioFlinger can perform resampling or downmixing, but it still prefers profiles that match the hardware's native capabilities.

##### Mixer/Output Selection

APM must now find an `audio_io_handle_t` (a mixer thread) that can reach that device.

Note: If Multi-Stream Decoder (MSD) HAL is present, APM may redirect the route to the MSD module for hardware decoding.
The MSD Audio HAL module is an abstraction allowing TV OEMs to insert the [Dolby's MS12 Multistream Decoder](https://professional.dolby.com/product/home-entertainment/dolby-multistream-decoder-ms12/) in the playback path without custom modification of their vendor audio HAL.
The MS12 module is designed to provide audio decoding and processing functionality for broadcast and OTT devices (TV,
STB and DMA) by integrating decoding, mixing, rendering and audio post-processing component technologies in a signal chain which has
multiple inputs and multiple outputs.

* **Direct Output Check**: If the flags or format require it (e.g., `FLAG_COMPRESS_OFFLOAD` or `FLAG_DIRECT`), APM tries to find an `IOProfile` that supports this device and calls `openDirectOutput()`.
* **Spatializer Check**: If the content is multichannel and spatialization is possible, it might return the `mSpatializerOutput`.
* **Existing Stream Match**: For standard PCM, APM looks at all **currently open** output streams in AudioFlinger.
  APM searches for an existing mixer thread in `AudioFlinger` that:
  * Supports the target device.
  * Has compatible flags (e.g., `FAST`, `DEEP_BUFFER`).
  * Matches the requested audio format and sample rate.
* **Opening a New Stream**: If no suitable mixer thread is open, APM looks at the available `MixPorts` (`IOProfile`) in the configuration data.

##### Selecting the Best Output among Multiple Candidates

If multiple open mixer threads (outputs) can reach the selected device, APM uses a tiered priority system ([**`selectOutput`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=selectOutput)) to choose the best one. The selection criteria, from highest to lowest priority, are:

* **Haptic Support**: If the session includes haptic data, the engine prefers outputs that support haptic playback.
* **Functional Flags**: It counts matching flags like `VOIP_RX`, `TTS`, or `INCALL_MUSIC`. It prefers an output that has the most matching requested flags while having the fewest *extra* unwanted functional flags.
* **Channel Mask Exact Match**: Prefers an output whose channel mask matches the track's request exactly.
* **Channel Count**: If no exact mask match exists, it prefers outputs with a higher channel count than requested (allowing for downmixing).
* **Sampling Rate**: If the requested rate is high, it prefers the output with the closest sampling rate that is greater than or equal to the target.
* **Performance Flags**: It checks for matches on performance-related flags like `FAST` or `DEEP_BUFFER`.
* **Format Match**: Prefers the output with the "closest" audio format (bit depth) to the requested one.
* **Primary Output**: If all else is equal, the output marked as `AUDIO_OUTPUT_FLAG_PRIMARY` is chosen.
* **First Available**: As a final fallback, it picks the first output in the candidate list.

##### Client Tracking

Once the output device and mixers have been successfully chosen, the APM creates a `TrackClientDescriptor` to track the new session and adds it to the mClients list of the SwOutputDescriptor of the chosen output mixer.

**APM** returns the `audio_io_handle_t` and `selectedDeviceId` to **AudioFlinger**.
**AudioFlinger** identifies the `PlaybackThread` matching the handle and creates a new `Track` object within that thread.
**Client** receive the track handle and can now start writing audio data to the shared memory buffer.

This sequence shows how the system identifies the correct output mixer and device for a new playback session.

```
sequenceDiagram
    participant Client as Client (App)
    participant AF as AudioFlinger
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager

    Client->>AF: IAudioFlinger::createTrack(attr, config, flags)
    AF->>APS: getOutputForAttr(attr, session, uid, config, flags)
    APS->>APM: getOutputForAttr(attr, config, flags)
    Note over APM: 1. Map Usage to Strategy<br/>2. Select Best Device<br/>3. Find/Open Mixer (IOProfile)
    APM-->>APS: output (audio_io_handle_t), portId, selectedDeviceId
    APS-->>AF: output, portId, selectedDeviceId
    AF->>AF: Create PlaybackThread (if new)<br/>Create Track object
    AF-->>Client: IAudioTrack handle
```

### Playback Start

When the app calls `track.play()`, `AudioPolicyManager::startOutput()` is called. This is the moment when APM ensures the **Audio Patch** is created and the HAL is actually configured to route the mixer's data to the physical speaker or headphones.

When the app starts playback, the system ensures the hardware is physically routed and active.

```
sequenceDiagram
    participant Client as Client (App)
    participant AF as AudioFlinger
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager
    participant ACT as APS::AudioCommandThread
    participant HAL as Audio HAL

    Client->>APS: startOutput(portId)
    APS->>APM: startOutput(portId)
    APM->>APM: startSource()
    APM->>APM: setOutputDevices(devices)
    APM->>APM: installPatch()
    APM->>APS: createAudioPatch(patch, delay)
    Note right of APS: Queue in Command Thread
    APS-->>APM: NO_ERROR
    APM-->>APS: NO_ERROR
    APS-->>Client: response (volume, muted)

    ACT->>AF: createAudioPatch(patch)
    AF->>AF: PatchPanel::createAudioPatch()
    AF->>HAL: DeviceHalInterface::createAudioPatch()
    HAL-->>AF: patch handle
```

The APS also checks if post-processing must be applied (as requested by the audio policy configuration) by calling [`AudioPolicyEffects::addOutputSessionEffects`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyEffects.cpp;q=addOutputSessionEffects).

### Routing Changes During Track Lifetime

Once an `AudioTrack` is created and playing, its routing is not fixed. Several conditions can trigger the Audio Policy Manager (APM) to re-evaluate and change the track's destination.

#### Triggers for Re-Routing

* **Device Connection/Disconnection**: Plugging in a wired headset, connecting a Bluetooth device, or removing a USB DAC.
* **Phone State Changes**: Transitioning from `AUDIO_MODE_NORMAL` to `AUDIO_RINGTONE` or `AUDIO_MODE_IN_CALL`.
* **Preferred strategy route**: The user or system forcing audio to a specific path (e.g., SpeakerPhone during a call).
* **Permission Changes**: An app losing or gaining a specific audio-related permission.
* **Dynamic Policy Mixes**: A new dynamic policy (like a remote submix for screen recording) being registered or unregistered.

#### The Re-Evaluation Workflow (`checkOutputForStrategy`)

When any of the above triggers occur, APM executes the following:

* **Engine Query**: APM calls the Engine (`getOutputDevicesForStrategy`) to see if the "New Best Device" for a given strategy differs from the "Old Cached Device".
  * **Compatibility Check**:
    - **Same Mixer**: If the new device can be reached by the **same mixer thread** the track is currently on, APM simply updates the **Audio Patch** (via AudioPolicyManager::setOutputDevices and `AudioFlinger::createAudioPatch`). The transition is seamless and silent to the app.
    - **Different Mixer**: If the new device requires a different mixer thread (e.g., moving from a `PRIMARY` output to a `DEEP_BUFFER` output), APM must perform a **Track Invalidation**.

##### Summary of Responsibilities

| Method | Key Responsibility |
| :---- | :---- |
| **`checkOutputForStrategy`** | Decides if a track **must move** to a different mixer. |
| **`selectOutput`** | Picks the **best compatible mixer** from the available pool. |
| **`invalidateTracks`** | Forces the app to **re-create** its `AudioTrack` (the "Nuclear" re-route). |
| **[`setOutputDevices`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=setOutputDevices)** | Performs a **seamless re-route** by updating the HAL patch. |
| **[`updateCallRouting`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=updateCallRouting)** | Manages the high-priority **Telephony** audio path. |

#### The Invalidation and Recovery Process

If a track must move to a new mixer thread:

* **Muting**: APM briefly mutes the strategy to prevent "pops" or glitchy audio during the transition.
* **Invalidation**: APM calls `mpClientInterface->invalidateTracks()`. This signal travels through `AudioPolicyService` to **AudioFlinger**.
* **AudioFlinger Signal**: AudioFlinger marks the track as invalid.
* **Client Recovery**:
  * The `AudioTrack` client (in the app process) receives an error or a callback indicating the track is invalid.
  * The client's recovery logic automatically **destroys the old track and creates a new one**.
  * This new track creation re-triggers the full `getOutputForAttr` workflow, allowing APM to pick the new, better mixer thread.
* **Unmuting**: Once the transition is complete, the audio is unmuted.

This mechanism ensures that Android can always provide the best possible audio experience (e.g., moving to a higher quality output when a DAC is plugged in) even if it requires a brief, managed interruption of the audio stream.

### Playback Stop

Stopping playback involves updating activity counters and potentially tearing down hardware paths to save power.

```
sequenceDiagram
    participant Client as Client (App)
    participant AF as AudioFlinger
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager
    participant ACT as APS::AudioCommandThread
    participant HAL as Audio HAL

    Client->>APS: stopOutput(portId)
    APS->>ACT: stopOutputCommand(portId)
    APS-->>Client: OK

    ACT->>APM: stopOutput(portId)
    APM->>APM: stopSource()
    Note over APM: Update Activity Counters
    APM->>APM: setOutputDevices()
    APM->>APS: releaseAudioPatch(handle, delay)

    ACT->>AF: releaseAudioPatch(handle)
    AF->>AF: PatchPanel::releaseAudioPatch()
    AF->>HAL: DeviceHalInterface::releaseAudioPatch()
```

The APS also checks if post-processing must be applied (as requested by the audio policy configuration) by calling [`AudioPolicyEffects::releaseOutputSessionEffects`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyEffects.cpp;q=releaseOutputSessionEffects).

### AudioTrack destruction

The final cleanup of the session resources happens as follows:

```
sequenceDiagram
    participant Client as Client (App)
    participant AF as AudioFlinger
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager
    participant ACT as APS::AudioCommandThread

    Client->>Client: delete AudioTrack
    Client->>AF: IAudioTrack::releaseBuffer / Destructor
    Client->>APS: releaseOutput(portId)
    APS->>ACT: releaseOutputCommand(portId)
    APS-->>Client: OK

    ACT->>APM: releaseOutput(portId)
    APM->>APM: removeClient(portId)
    Note over APM: If Direct Output & Last Client:
    APM->>APM: closeOutput(ioHandle)
    APM->>APS: closeOutput(ioHandle)
    APS->>AF: IAudioFlinger::closeOutput(ioHandle)
    AF->>AF: Destroy PlaybackThread
```

## Capture (AudioRecord)

The audio capture path (`AudioRecord`) follows a logic similar to playback but with unique constraints regarding concurrency and input sharing.
The capture path is similar to playback but includes stricter rules regarding concurrency and system-wide privacy.

### AudioRecord Creation

#### Client Request (`AudioRecord.cpp`)

* The app creates an `AudioRecord` with `AudioAttributes` (Source, e.g., `MIC`), `AudioConfig` (Format, Rate), and `flags`.
* The client sends a Binder request to **AudioFlinger** to create a record track by calling AudioFlinger::createRecord.
* **AudioFlinger** calls AudioPolicyService::getInputForAttr().

#### Audio Policy Manager Decision (`AudioPolicyManager.cpp`)

#### **Device Selection**

* APM asks the Engine for the best input device based on the `AudioSource` (e.g., `MIC`, `VOICE_COMMUNICATION`) by calling **`mEngine->getInputDeviceForAttributes()`**.
* The Engine:
  * checks for **Dynamic Policies** (like `REMOTE_SUBMIX`) that might intercept the capture.

**NOTE: this is different from playback workstream where the dynamic audio policy check is done by APM and not the engine: both workflows could be aligned.**

* evaluates the current state and returns the best input device (e.g., `AUDIO_DEVICE_IN_BUILTIN_MIC` or `AUDIO_DEVICE_IN_BLUETOOTH_SCO_HEADSET`).

#### **Input Mixer/Stream Selection (`getInputForDevice`)**

APM must find an `audio_io_handle_t` (a Record Thread in AudioFlinger) for the device.
Unlike playback, input streams are often exclusive.

* If the chosen `IOProfile` has a `maxOpenCount` of 1 and a stream is already open, APM evaluates **Priority**.
  * **Reuse Check**: APM looks for an already-opened input thread that:
    * Uses the same `IOProfile`.
    * Has the same session ID (already active).
    * Is a `REMOTE_SUBMIX` with the same virtual address.
  * **Profile Match**: If no reusable thread is found, APM searches the `HwModules` for a compatible `IOProfile` (Input Mix Port) using **`getInputProfile()`**.
  * It checks for flags like `AUDIO_INPUT_FLAG_FAST` or `AUDIO_INPUT_FLAG_MMAP_NOIRQ`.

* **Preemption**: If the new request has higher priority (e.g., a Voice Call or Assistant), APM may **close** an existing lower-priority capture stream to make room for the new one.

#### **Opening the Input**

* APM calls **`AudioFlinger::openInput()`**.
* AudioFlinger creates a `RecordThread` and interfaces with the Audio HAL to start the hardware capture.
* APM creates an **`AudioInputDescriptor`** to track this new stream.

#### Client Tracking

* APM creates a **`RecordClientDescriptor`** for the specific app session.
* The client descriptor is added to the AudioInputDescriptor's mClients map.
* APM returns the input handle and the selected device ID to AudioFlinger, which returns them to the app.

### Capture Start

When the app calls `record.startRecording()`:

* **`AudioPolicyManager::startInput()`** is called.
* APS checks if any other high-priority capture is active that might silence this one (e.g., a "privacy" silence if a background app tries to record while the foreground app is also recording).
* If allowed, APM ensures the **Audio Patch** is active and signals the HAL to begin delivering data.

Activating the microphone and starting the data flow.

```
sequenceDiagram
    participant Client as Client (App)
    participant AF as AudioFlinger
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager
    participant ACT as APS::AudioCommandThread
    participant HAL as Audio HAL

    Client->>APS: startInput(portId)
    APS->>APS: UidPolicy::updateUidStates_l()
    Note right of APS: Security/Privacy Check
    APS->>APM: startInput(portId)
    APM->>APM: setInputDevice(device)
    APM->>APM: installPatch()
    APM->>APS: createAudioPatch(patch, delay)
    APS-->>APM: NO_ERROR
    APM-->>APS: NO_ERROR
    APS-->>Client: status

    ACT->>AF: createAudioPatch(patch)
    AF->>HAL: DeviceHalInterface::createAudioPatch()
    HAL-->>AF: patch handle
```

### Capture Stop

Stopping the microphone and clearing activity happens as follows:

```
sequenceDiagram
    participant Client as Client (App)
    participant AF as AudioFlinger
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager
    participant ACT as APS::AudioCommandThread
    participant HAL as Audio HAL

    Client->>APS: stopInput(portId)
    APS->>APS: UidPolicy::updateUidStates_l()
    APS->>APM: stopInput(portId)
    APM->>APM: resetInputDevice()
    APM->>APS: releaseAudioPatch(handle)
    APS-->>Client: OK

    ACT->>AF: releaseAudioPatch(handle)
    AF->>HAL: DeviceHalInterface::releaseAudioPatch()
```

### AudioRecord Destruction

Releasing the record session happens as follows:

```
sequenceDiagram
    participant Client as Client (App)
    participant AF as AudioFlinger
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager

    Client->>Client: delete AudioRecord
    Client->>AF: IAudioRecord destructor
    Client->>APS: releaseInput(portId)
    APS->>APM: releaseInput(portId)
    APM->>APM: removeClient(portId)
    Note over APM: If Last Client:
    APM->>APM: closeInput(ioHandle)
    APM->>APS: closeInput(ioHandle)
    APS->>AF: IAudioFlinger::closeInput(ioHandle)
    AF->>AF: Destroy RecordThread
```

## Removable Device Connection/Disconnection Workflows

Connecting or disconnecting a removable device (e.g., Bluetooth Headset, USB DAC, Wired Headphones) triggers a system-wide routing re-evaluation.

### Detailed Flow of Routing Re-evaluation

When a key condition changes (e.g., a headset is plugged in or a call starts), the Audio Policy Manager (APM) must re-evaluate the routing of every active audio track. This is a complex, multistep process involving the following methods in order:

When `checkOutputForStrategy` is executed during a connection change:

* **Engine Query**: `mEngine->getOutputDevicesForStrategy()` returns the new "best" device.
* **Compatibility Check**: APM checks if the current `SwAudioOutputDescriptor` (Mixer Thread) can still reach the new device.
* **Path Choice**:
  * If **Yes**: The transition is seamless via `setOutputDevices`. The HAL is updated with a new patch, but the `AudioTrack` continues running on the same thread.
  * If **No** (e.g., moving from a `PRIMARY` speaker mixer to a `COMPRESS_OFFLOAD` USB mixer): The track is **invalidated**. The client must destroy and re-create the `AudioTrack`, which allows `getOutputForAttr` to pick the new, correct mixer thread.

#### Trigger and State Update

* **`setDeviceConnectionState()`**: The entry point. It updates the `mAvailableOutputDevices` list.
* [**`setEngineDeviceConnectionState()`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=setEngineDeviceConnectionState): Notifies the Engine so it can update its internal routing tables and clear caches.

#### Structural Analysis ([**`checkForDeviceAndOutputChanges`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=checkForDeviceAndOutputChanges))

* [**`checkOutputForAllStrategies()`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=checkOutputForAllStrategies): Loops through every defined Product Strategy.
* **`checkOutputForStrategy(strategy)`**: The core decision logic for a specific strategy.
  * Calls **`mEngine->getOutputDevicesForStrategy()`** to get the *new* best device.
  * Compares the *new* device with the *old* device (from `mPreviousOutputs`).
  * Determines if the current mixer thread (output) can still reach the new device.
* **`selectOutput()`**: If the current mixer is incompatible, this method is called to find a better, already-opened mixer thread.
* [**`invalidateStreams()`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=invalidateStreams): If a better mixer is found (or a new one must be opened), APM calls this to signal the client. This leads to **`AudioPolicyClient::invalidateTracks()`**.

#### Patch Updates (`setOutputDevices`)

For tracks that *don't* need a mixer change but just need to move to a new physical port on the same HAL:

* [**`getNewOutputDevices`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=getNewOutputDevices): Calculates the combined device set for all active strategies on a specific output.
* **`setOutputDevices(desc, newDevices)`**: The command to change hardware routing.
* **`createAudioPatch()`**: Sent to AudioFlinger to physically re-route the mixer's output in the HAL.

#### Special Case \- Voice Calls

**`updateCallRouting()`**: If the event was a phone state change, this specialized method ensures the hardware "Voice" path (which often bypasses software mixers) is updated correctly across all involved HAL modules.

#### Notification

**`onAudioPortListUpdate()`**: Finally, APM notifies all system observers (like the Java `AudioService`) that the global audio topology has changed.

### Removable Device Connection (e.g., Plugging in Headset)

This sequence shows how the system detects a new device, updates its topology, and moves active playback to the new hardware.

```
sequenceDiagram
    participant Sys as AudioService (Java)
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager
    participant Eng as AudioPolicyEngine
    participant ACT as APS::AudioCommandThread
    participant AF as AudioFlinger
    participant HAL as Audio HAL

    Sys->>APS: setDeviceConnectionState(AVAILABLE, device)
    APS->>APM: setDeviceConnectionState(device)
    APM->>APM: Update mAvailableOutputDevices
    APM->>Eng: setDeviceConnectionState(device, AVAILABLE)
    Note over Eng: Invalidate Routing Cache

    APM->>APM: checkForDeviceAndOutputChanges()
    APM->>APM: checkOutputForAllStrategies()

    rect rgb(240, 240, 240)
    Note over APM: Case A: Seamless Re-route (Same Mixer)
    APM->>APM: setOutputDevices(newDevices)
    APM->>APM: installPatch()
    APM->>APS: createAudioPatch(patch)
    ACT->>AF: createAudioPatch(patch)
    AF->>HAL: createAudioPatch(patch)
    end

    rect rgb(230, 230, 255)
    Note over APM: Case B: Track Invalidation (Mixer Change)
    APM->>APS: invalidateTracks(clients)
    APS->>ACT: invalidateTracksCommand(clients)
    ACT->>AF: invalidateTracks(clients)
    AF->>Sys: [Callback] onRoutingUpdated / Invalidate
    Sys->>AF: [App Recovery] Re-create Track
    Note right of Sys: Triggers Creation Flow (getOutputForAttr)
    end

    APM->>APS: onAudioPortListUpdate()
    APS->>Sys: [Callback] onAudioPortListUpdate()
```

### Removable Device Disconnection (e.g., Unplugging Headphones)

When a device is removed, the system must move audio back to fallback devices (like the Built-in Speaker).

```
sequenceDiagram
    participant Sys as AudioService (Java)
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager
    participant Eng as AudioPolicyEngine
    participant ACT as APS::AudioCommandThread
    participant AF as AudioFlinger
    participant HAL as Audio HAL

    Sys->>APS: setDeviceConnectionState(UNAVAILABLE, device)
    APS->>APM: setDeviceConnectionState(device)

    APM->>APM: broadcastDeviceConnectionState(PREPARE_TO_DISCONNECT)
    HAL-->>APM: OK

    APM->>APM: remove device from mAvailableOutputDevices
    APM->>Eng: setDeviceConnectionState(device, UNAVAILABLE)

    APM->>APM: checkForDeviceAndOutputChanges()
    Note over APM: Re-evaluates routing to fallback devices (e.g. Speaker)

    rect rgb(240, 240, 240)
    Note over APM: Case A: Seamless Re-route
    APM->>APM: setOutputDevices(FallbackDevices)
    APM->>APS: createAudioPatch(patch)
    ACT->>AF: createAudioPatch(patch)
    end

    rect rgb(230, 230, 255)
    Note over APM: Case B: Track Invalidation
    APM->>APS: invalidateTracks(clients)
    Note right of APS: Forces App to re-create track on new mixer
    end

    APM->>APM: closeOutput() (if direct output was used)
    APM->>APS: onAudioPortListUpdate()

    APM->>APM: broadcastDeviceConnectionState(DISCONNECTED)
    HAL-->>APM: OK
```

## Phone Call Routing Workflows

Phone call routing is a complex state change in the audio system, involving a shift in the entire hardware topology to connect the Cellular Modem (Telephony) to the user's audio peripherals.

### Call Routing Architecture

There are two main ways the system handles the audio bridge between the modem and the hardware:

| Component | Legacy Routing (Primary HAL) | Hardware Bridging (AIDL HAL or HAL version >= 3.0) |
| :---- | :---- |:-----------------------------------------------------|
| **RX Path** | `setOutputDevices` on Primary Mixer. | `createAudioPatch` from `TELEPHONY_RX` device.       |
| **TX Path** | Implicitly handled by Primary HAL mode. | `createAudioPatch` to `TELEPHONY_TX` device.         |
| **Logic** | Policy assumes HAL manages internal mux. | Policy explicitly tells HAL to bridge ports.         |

### Key Components in Call Routing

* **`Telephony_RX` (Input Device)**: Represents the audio stream coming *from* the cellular modem.
* **`Telephony_TX` (Output Device)**: Represents the destination for the user's voice going *to* the cellular modem.
* [**`updateCallRoutingInternal`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=updateCallRoutingInternal): The heart of the logic. It calculates whether the current hardware supports "Hardware Patching" (direct port-to-port connection) or if it must rely on legacy "Primary Output" routing.
* [**`setStrategyMute`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/managerdefault/AudioPolicyManager.cpp;q=setStrategyMute): Automatically triggered during call transitions to ensure that media or notifications (which might have been playing on speakers) do not "leak" into the earpiece at the start of a call.

### Entering a Call (`MODE_IN_CALL`)

When a call starts, `AudioService` notifies the policy system. This triggers a transition from "Media Mode" (App \-\> Mixer \-\> Speaker) to "Call Mode" (Modem \<-\> Peripheral).

```
sequenceDiagram
    participant Sys as AudioService (Java)
    participant APS as AudioPolicyService
    participant APM as AudioPolicyManager
    participant Eng as AudioPolicyEngine
    participant ACT as APS::AudioCommandThread
    participant AF as AudioFlinger
    participant HAL as Audio HAL

    Sys->>APS: setPhoneState(AUDIO_MODE_IN_CALL)
    APS->>AF: AudioSystem::setMode(AUDIO_MODE_IN_CALL)
    AF->>HAL: DeviceHalInterface::setMode(IN_CALL)

    APS->>APM: setPhoneState(AUDIO_MODE_IN_CALL)
    APM->>APM: Mute Media/Sonification (avoid tails)
    APM->>APM: updateCallRouting()

    Note over APM: Path A: RX (Modem -> User)
    APM->>APM: selectBestRxSinkDevicesForCall()
    APM->>APM: connectTelephonyRxAudioSource()
    APM->>APS: createAudioPatch(Telephony_RX -> Device)

    Note over APM: Path B: TX (User -> Modem)
    APM->>APM: connectTelephonyTxAudioSource()
    APM->>APS: createAudioPatch(Mic -> Telephony_TX)

    APS->>ACT: Queues Patch Commands
    ACT->>AF: createAudioPatch(RX)
    ACT->>AF: createAudioPatch(TX)
    AF->>HAL: hardware_bridge(TX/RX)
```

### Call Device Switching (e.g., Switching to Bluetooth during a call)

If the user toggles Speaker or Bluetooth during an active call, the system must update the hardware bridges.

```
sequenceDiagram
    participant Sys as AudioService (Java)
    participant APM as AudioPolicyManager
    participant APS as AudioPolicyService
    participant ACT as APS::AudioCommandThread
    participant AF as AudioFlinger
    participant HAL as Audio HAL

    Sys->>APM: setDevicesRoleForStrategy(PHONE, ROLE_PREFERRED, BT_SCO)
    APM->>APM: updateCallRouting()

    Note over APM: 1. Identify current patches
    APM->>APS: releaseAudioPatch(Old_RX_Patch)
    APM->>APS: releaseAudioPatch(Old_TX_Patch)

    Note over APM: 2. Create new bridges to BT SCO
    APM->>APM: connectTelephonyRxAudioSource(BT_SCO)
    APM->>APM: connectTelephonyTxAudioSource(BT_SCO_Mic)

    APS->>ACT: Queue Patch Updates
    ACT->>AF: createdAudioPatch(TELEPHONY_RX, BT_SCO)
    ACT->>AF: createdAudioPatch(BT_SCO_mic, TELEPHONY_TX)
    AF->>HAL: createdAudioPatch(TELEPHONY_RX, BT_SCO)
    AF->>HAL: createdAudioPatch(BT_SCO_mic, TELEPHONY_TX)
```

### Call Termination

* **Mode Reset**: `AudioService` sets state back to `MODE_NORMAL`.
* **Patch Teardown**: `APM` calls `disconnectTelephonyAudioSource`, which releases the TX and RX hardware patches.
* **Media Restoration**: Mutes are lifted, and the routing is evaluated back to media defaults.

# Audio Policy Callbacks and System Notifications

The Audio Policy Manager (APM) often needs to notify the rest of the system about changes it has made or observed (e.g., a new device connected, a volume group changed). This is implemented through a robust callback mechanism that bridges the native policy manager to other process boundaries.

APS maintains the communication link between the native audio framework and the rest of the OS.

* **Listener Registry**: It manages a list of `NotificationClient` objects (usually the Java `AudioService`).
* **Dynamic Updates**: Whenever the routing, volume groups, or device list changes, APS packages these updates and sends them via Binder to the system UI and other observers.

## The Callback Interface: [`IAudioPolicyServiceClient`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/base/media/java/android/media/IAudioPolicyServiceClient.aidl)

This is a `oneway` AIDL interface defined in `android.media`. It ensures that notifications are sent asynchronously and do not block the audio service if a client is slow to respond.

**Key Callbacks:**

* **`onAudioPortListUpdate()`**: Triggered when the available audio hardware topology changes (e.g., HDMI plugged in).
* **[`onAudioPatchListUpdate()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=onAudioPatchListUpdate)**: Triggered when the routing between mixers and devices changes.
* **[`onAudioVolumeGroupChanged()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=onAudioVolumeGroupChanged)**: Notifies that a volume index or range has changed for a specific group.
* **[`onRecordingConfigurationUpdate()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=onRecordingConfigurationUpdate)**: Essential for system privacy; it notifies when an app starts/stops recording and provides the exact configuration (format, effects).
* **[`onRoutingUpdated()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=onRoutingUpdated)**: A general-purpose notification that a re-evaluation of routing has completed.
* **[`onDynamicPolicyMixStateUpdate()`](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyClientImpl.cpp;q=onDynamicPolicyMixStateUpdate)**: Notifies if a virtual loopback mix (like screen capture) has become active or inactive.

## Client Management

APS maintains a registry of all processes interested in these notifications.

* **Registration**: A client process (like the Java `AudioService` or a specialized system app) calls **`AudioPolicyService::registerClient()`**, passing its `IAudioPolicyServiceClient` Binder object.
* **Data Structure**: APS uses a `DefaultKeyedVector<int64_t, sp<NotificationClient>>` named **`mNotificationClients`**.
  * The key is a **token** generated from the client's UID and PID.
  * [**`NotificationClient`**](https://cs.android.com/android/platform/superproject/+/android-latest-release:frameworks/av/services/audiopolicy/service/AudioPolicyService.h;q=NotificationClient): A wrapper class that implements `IBinder::DeathRecipient`. If the client process crashes, the `binderDied` callback is triggered, and APS automatically removes it from the list to prevent memory leaks.
* **Locking**: This list is protected by the **`mNotificationClientsMutex`**, which is separate from the main policy mutex to prevent deadlocks during cross-process broadcasts.

## Callback Propagation Workflow

The flow of a notification from the core logic to an app looks like this:f

* **Trigger (APM)**: `AudioPolicyManager` detects a change (e.g., in `setDeviceConnectionState`).
* **Notification (APM \-\> APS)**: APM calls its client interface: `mpClientInterface->onAudioPortListUpdate()`.
* **Command Queuing (APS)**: `AudioPolicyService::AudioPolicyClient` receives the call. Instead of calling clients immediately, it sends an **`UPDATE_AUDIOPORT_LIST`** command to the **`AudioCommandThread`**.
* **Asynchronous Execution**: The `AudioCommandThread` wakes up and calls `AudioPolicyService::doOnAudioPortListUpdate()`.
* **Broadcasting**:
  * APS acquires the `mNotificationClientsMutex`.
  * It iterates through the map of `NotificationClient` objects.
  * For each client, it calls the Binder method (e.g., `mAudioPolicyServiceClient->onAudioPortListUpdate()`).
* **Reception**: The remote process (e.g., `AudioService.Java`) receives the Binder call and updates its internal UI or state.

### Why this complexity?

* **Responsiveness**: APM shouldn't wait for a Binder call to a Java app to finish before it can handle the next routing request.
* **Deadlock Prevention**: If APM called `AudioService` synchronously, and `AudioService` tried to call back into APM (a common pattern), the system would deadlock. The `AudioCommandThread` acts as a "buffer" to break this cycle.
* **Filtering**: APS can choose to enable/disable specific callbacks for specific clients (e.g., via `setAudioPortCallbacksEnabled`) to reduce unnecessary IPC traffic.