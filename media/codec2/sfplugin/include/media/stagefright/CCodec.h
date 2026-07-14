/*
 * Copyright (C) 2017 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef C_CODEC_H_
#define C_CODEC_H_

#include <atomic>
#include <chrono>
#include <list>
#include <memory>
#include <set>

#include <C2Component.h>
#include <codec2/hidl/client.h>

#include <android/native_window.h>
#include <media/hardware/MetadataBufferType.h>
#include <media/stagefright/foundation/Mutexed.h>
#include <media/stagefright/CodecBase.h>
#include <media/stagefright/FrameRenderTracker.h>
#include <media/stagefright/MediaDefs.h>
#include <media/stagefright/SkipCutBuffer.h>
#include <utils/NativeHandle.h>
#include <hardware/gralloc.h>
#include <nativebase/nativebase.h>

namespace android {

class CCodecBufferChannel;
class CCodecResources;
class InputSurfaceWrapper;
struct CCodecConfig;
struct MediaCodecInfo;

/**
 * @brief Stagefright CodecBase implementation for Codec2 (C2).
 *
 * CCodec functions as a system-level bridge between the legacy, message-oriented
 * Stagefright framework (MediaCodec Client) and the modern functional,
 * transaction-oriented Codec2 HAL.
 *
 * @note Threading Model:
 * CCodec runs operations in a serialized thread loop using Stagefright's
 * ALooper and AHandler patterns. Public initiate*() calls immediately return
 * after posting asynchronous events (e.g. @c kWhatAllocate, @c kWhatStart) to the handler
 * queue. Operations are completed inside the sequential context of @c onMessageReceived().
 */
class CCodec : public CodecBase {
public:
    CCodec();

    /**
     * @brief Retrieves the buffer pipeline channel for this instance.
     * @return std::shared_ptr<BufferChannelBase> representing the CCodecBufferChannel.
     */
    virtual std::shared_ptr<BufferChannelBase> getBufferChannel() override;

    /**
     * @brief Async command to create and allocate a Codec2 client component.
     * @param msg AMessage payload containing target component name, MIME type,
     *            and metadata details.
     */
    virtual void initiateAllocateComponent(const sp<AMessage> &msg) override;

    /**
     * @brief Async command to configure component properties.
     * @param msg AMessage format map containing dynamic target parameter descriptions.
     */
    virtual void initiateConfigureComponent(const sp<AMessage> &msg) override;

    /**
     * @brief Async command to create a graphics input surface (used for graphic/video
     *        encoder pipelines).
     */
    virtual void initiateCreateInputSurface() override;

    /**
     * @brief Async command to bind a persistent input surface to the encoder.
     * @param surface PersistentSurface handle to pull frames from.
     */
    virtual void initiateSetInputSurface(const sp<PersistentSurface> &surface) override;

    /**
     * @brief Async command to allocate active pools, register listeners, and
     *        trigger driver startup.
     */
    virtual void initiateStart() override;

    /**
     * @brief Async command to stop the input queues and shut down active component channels.
     * @param keepComponentAllocated If true, stops processing but preserves driver state.
     */
    virtual void initiateShutdown(bool keepComponentAllocated = false) override;

    /**
     * @brief Binds a window native graphics output surface for rendering.
     * @param surface Surface handle where decoded frames are sent.
     * @param generation Unique state tracker generation identifier.
     * @return status_t return code (OK, BAD_VALUE, or INVALID_OPERATION).
     */
    virtual status_t setSurface(const sp<Surface> &surface, uint32_t generation) override;

    virtual void signalFlush() override;
    virtual void signalResume() override;

    virtual void signalSetParameters(const sp<AMessage> &params) override;
    virtual void signalEndOfInputStream() override;
    virtual void signalRequestIDRFrame() override;

    virtual status_t querySupportedParameters(std::vector<std::string> *names) override;
    virtual status_t describeParameter(
            const std::string &name, CodecParameterDescriptor *desc) override;
    virtual status_t subscribeToParameters(const std::vector<std::string> &names) override;
    virtual status_t unsubscribeFromParameters(const std::vector<std::string> &names) override;

    virtual std::vector<InstanceResourceInfo> getRequiredSystemResources() override;

    /**
     * @brief Watchdog query triggered by the framework to monitor pipeline health.
     *
     * If the current active state change operation has exceeded the configured
     * deadline (stored in @c mDeadline), CCodec will dump thread stacks, report
     * a deadlock status, and forcefully release driver resources to prevent system freezing.
     */
    void initiateReleaseIfStuck();
    void onWorkDone(std::list<std::unique_ptr<C2Work>> &workItems);
    void onInputBufferDone(uint64_t frameIndex, size_t arrayIndex);

    static PersistentSurface *CreateInputSurface(
            const std::shared_ptr<Codec2Client> &client = nullptr);

    static status_t CanFetchLinearBlock(
            const std::vector<std::string> &names, const C2MemoryUsage &usage, bool *isCompatible);

    static std::shared_ptr<C2LinearBlock> FetchLinearBlock(
            size_t capacity, const C2MemoryUsage &usage, const std::vector<std::string> &names);

    static status_t CanFetchGraphicBlock(
            const std::vector<std::string> &names, bool *isCompatible);

    static std::shared_ptr<C2GraphicBlock> FetchGraphicBlock(
            int32_t width,
            int32_t height,
            int32_t format,
            uint64_t usage,
            const std::vector<std::string> &names);

    static std::vector<GlobalResourceInfo> GetGloballyAvailableResources();

protected:
    virtual ~CCodec();

    virtual void onMessageReceived(const sp<AMessage> &msg) override;

private:
    typedef std::chrono::steady_clock::time_point TimePoint;

    status_t tryAndReportOnError(std::function<status_t()> job);

    void initiateStop();
    void initiateRelease(bool sendCallback = true);

    void allocate(const sp<MediaCodecInfo> &codecInfo);
    void configure(const sp<AMessage> &msg);
    void start();
    void stop(bool pushBlankBuffer);
    void flush();
    void release(bool sendCallback, bool pushBlankBuffer, sp<ALooper> codecLooper);

    /**
     * Creates an input surface for the current device configuration compatible with CCodec.
     * This could be backed by the C2 HAL or the OMX HAL.
     */
    sp<PersistentSurface> createCompatibleInputSurface();

    /// Creates an input surface to the OMX HAL
    static sp<PersistentSurface> CreateOmxInputSurface();

    /// handle a create input surface call
    void createInputSurface();
    void setInputSurface(const sp<PersistentSurface> &surface);
    status_t setupInputSurface(const std::shared_ptr<InputSurfaceWrapper> &surface);

    void setDeadline(
            const TimePoint &now,
            const std::chrono::milliseconds &timeout,
            const char *name);

    status_t configureTunneledVideoPlayback(
            const std::shared_ptr<Codec2Client::Component> comp,
            sp<NativeHandle> *sidebandHandle,
            const sp<AMessage> &msg);

    enum {
        kWhatAllocate,
        kWhatConfigure,
        kWhatStart,
        kWhatFlush,
        kWhatStop,
        kWhatRelease,
        kWhatCreateInputSurface,
        kWhatSetInputSurface,
        kWhatSetParameters,

        kWhatWorkDone,
        kWhatWatch,
    };

    /**
     * @brief Internal CCodec structural state machine states.
     */
    enum {
        RELEASED,    ///< Component has been fully terminated and resources released.
        ALLOCATED,   ///< Component is instantiated and configured, but not active.
        FLUSHED,     ///< Component is running but empty of pending queue frames.
        RUNNING,     ///< Active operational data pipeline processing.

        // Transit states representing active thread loops:
        ALLOCATING,  ///< Transit state: RELEASED -> ALLOCATED
        STARTING,    ///< Transit state: ALLOCATED -> RUNNING
        STOPPING,    ///< Transit state: RUNNING -> ALLOCATED
        FLUSHING,    ///< Transit state: RUNNING -> FLUSHED
        RESUMING,    ///< Transit state: FLUSHED -> RUNNING
        RELEASING,   ///< Transit state: {ANY EXCEPT RELEASED} -> RELEASED
    };

    struct State {
        inline State() : mState(RELEASED) {}
        inline int get() const { return mState; }
        inline void set(int newState) { mState = newState; }

        std::shared_ptr<Codec2Client::Component> comp;
    private:
        int mState;
    };

    struct NamedTimePoint {
        NamedTimePoint() : mTimePoint(TimePoint::max()), mName("") {}

        inline void set(
                const TimePoint &timePoint,
                const char *name) {
            mTimePoint = timePoint;
            mName = name;
        }

        inline TimePoint get() const { return mTimePoint; }
        inline const char *getName() const { return mName; }
    private:
        TimePoint mTimePoint;
        const char *mName;
    };

    /// Mutex-guaranteed operational state tracker wrapping current C2 client component references.
    Mutexed<State> mState;
    /// Shared pipeline buffer transit channel driving active input/output frames.
    std::shared_ptr<CCodecBufferChannel> mChannel;

    /// Client handle providing raw Binder IPC access to the remote C2 HAL service process.
    std::shared_ptr<Codec2Client> mClient;
    /// Listener implementation dispatching driver events (like onWorkDone, onTripped).
    std::shared_ptr<Codec2Client::Listener> mClientListener;
    struct ClientListener;

    /// Current operation timing window deadline monitored by the pipeline watchdog.
    Mutexed<NamedTimePoint> mDeadline;

    /// Mutex-guaranteed helper wrapping compile-time dynamic parameters and
    /// active format specifications.
    Mutexed<std::unique_ptr<CCodecConfig>> mConfig;
    /// Queue cache buffering completed C2Work transactions before processing on the loop.
    Mutexed<std::list<std::unique_ptr<C2Work>>> mWorkDoneQueue;

    bool mReleaseCompleted;

    sp<AMessage> mMetrics;
    std::unique_ptr<CCodecResources> mCodecResources;

    friend class CCodecCallbackImpl;

    DISALLOW_EVIL_CONSTRUCTORS(CCodec);
};

}  // namespace android

#endif  // C_CODEC_H_
