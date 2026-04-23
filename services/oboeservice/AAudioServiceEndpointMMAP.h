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

#ifndef AAUDIO_SERVICE_ENDPOINT_MMAP_H
#define AAUDIO_SERVICE_ENDPOINT_MMAP_H

#include <atomic>
#include <functional>
#include <memory>
#include <vector>

#include <android/media/SharedFileRegion.h>

#include "client/AudioStreamInternal.h"
#include "client/AudioStreamInternalPlay.h"
#include "binding/AAudioServiceMessage.h"
#include "AAudioServiceEndpointShared.h"
#include "AAudioServiceStreamShared.h"
#include "AAudioServiceStreamMMAP.h"
#include "AAudioMixer.h"
#include "AAudioService.h"
#include "SharedMemoryWrapper.h"

namespace aaudio {

/**
 * This is used by AAudioServiceStreamMMAP to access the MMAP devices
 * through AudioFlinger.
 */
class AAudioServiceEndpointMMAP
        : public AAudioServiceEndpoint
        , public android::MmapStreamCallback {

public:
    explicit AAudioServiceEndpointMMAP(android::AAudioService &audioService);

    ~AAudioServiceEndpointMMAP() override = default;

    std::string dump() const override;

    aaudio_result_t open(const aaudio::AAudioStreamRequest &request) override;

    void close() override EXCLUDES(mMmapStreamLock);

    aaudio_result_t startStream(android::sp<AAudioServiceStreamBase> stream,
                                audio_port_handle_t clientHandle) override
                                EXCLUDES(mMmapStreamLock);

    aaudio_result_t stopStream(android::sp<AAudioServiceStreamBase> stream,
                               audio_port_handle_t clientHandle) override;

    aaudio_result_t createClient(const android::AudioClient& client,
                                  const audio_attributes_t& attr,
                                  audio_port_handle_t* clientHandle,
                                  audio_io_handle_t* ioHandle,
                                  android::media::SharedFileRegion* sharedFileRegion) final
                                  EXCLUDES(mMmapStreamLock);
    aaudio_result_t startClient(audio_port_handle_t clientHandle) final EXCLUDES(mMmapStreamLock);

    aaudio_result_t stopClient(audio_port_handle_t clientHandle) final EXCLUDES(mMmapStreamLock);

    aaudio_result_t releaseClient(audio_port_handle_t clientHandle) final
            EXCLUDES(mMmapStreamLock);

    void releaseClientWhenWakeUp(audio_port_handle_t clientHandle) final EXCLUDES(mLockStreams);

    aaudio_result_t standby() override EXCLUDES(mMmapStreamLock);

    aaudio_result_t exitStandby(AudioEndpointParcelable* parcelable) override
            EXCLUDES(mMmapStreamLock);

    aaudio_result_t updateCounterMemory(
            std::shared_ptr<android::media::SharedFileRegion>& sharedFileRegion) override
            EXCLUDES(mMmapStreamLock);

    aaudio_result_t drain(
            int64_t wakeUpNanos, bool allowSoftWakeUp,
            android::audio_utils::TimerQueue::handle_t* handle) final EXCLUDES(mMmapStreamLock);

    aaudio_result_t activate(android::audio_utils::TimerQueue::handle_t handle)
            final EXCLUDES(mMmapStreamLock);

    aaudio_result_t setPlaybackParameters(
            const android::media::audio::common::AudioPlaybackRate& rate)
            final EXCLUDES(mMmapStreamLock);

    aaudio_result_t getPlaybackParameters(
            android::media::audio::common::AudioPlaybackRate* rate) final EXCLUDES(mMmapStreamLock);

    aaudio_result_t getFreeRunningPosition(int64_t *positionFrames, int64_t *timeNanos) override
             EXCLUDES(mMmapStreamLock);

    aaudio_result_t getTimestamp(int64_t *positionFrames, int64_t *timeNanos) override;

    void handleTearDownAsync(audio_port_handle_t portHandle);

    // -------------- Callback functions for MmapStreamCallback ---------------------
    void onTearDown(audio_port_handle_t portHandle) override;

    void onVolumeChanged(float volume) override;

    void onRoutingChanged(const android::DeviceIdVector& deviceIds) override;

    void onSoundDoseChanged(bool active) final;

    void onWakeUp(android::audio_utils::TimerQueue::handle_t handle) final;
    // ------------------------------------------------------------------------------

    aaudio_result_t getDownDataDescription(AudioEndpointParcelable* parcelable);

    int64_t getHardwareTimeOffsetNanos() const {
        return mHardwareTimeOffsetNanos;
    }

    aaudio_result_t getObservablePosition(uint64_t *positionFrames, int64_t *timeNanos)
            EXCLUDES(mMmapStreamLock);

    int64_t nextDataReportTime() EXCLUDES(mMmapStreamLock);

    void reportData() EXCLUDES(mMmapStreamLock);

private:

    /**
     *
     * @return true if mMapStream was cleared
     */
    bool close_l() REQUIRES(mMmapStreamLock);

    aaudio_result_t openWithConfig(audio_config_base_t* config) EXCLUDES(mMmapStreamLock);

    aaudio_result_t createMmapBuffer_l() REQUIRES(mMmapStreamLock);

    MonotonicCounter                          mFramesTransferred;

    // Interface to the AudioFlinger MMAP support.
    mutable std::mutex                        mMmapStreamLock;
    android::sp<android::MmapStreamInterface> mMmapStream GUARDED_BY(mMmapStreamLock);

    struct audio_mmap_buffer_info             mMmapBufferinfo;

    android::AAudioService                    &mAAudioService;

    std::unique_ptr<SharedMemoryWrapper>      mAudioDataWrapper;

    int64_t                                   mHardwareTimeOffsetNanos = 0; // TODO get from HAL

    aaudio_result_t                           mHalExternalPositionStatus = AAUDIO_OK;
    uint64_t                                  mLastPositionFrames = 0;
    int64_t                                   mTimestampNanosForLastPosition = 0;
    int32_t                                   mTimestampGracePeriodMs;
    int32_t                                   mFrozenPositionCount = 0;
    int32_t                                   mFrozenTimestampCount = 0;
    int64_t                                   mDataReportOffsetNanos = 0;

    bool                                      mNeedToCatchUp GUARDED_BY(mMmapStreamLock) {false};

    bool mShouldReleaseClientWhenWakeUp GUARDED_BY(mLockStreams){false};

};

} /* namespace aaudio */

#endif //AAUDIO_SERVICE_ENDPOINT_MMAP_H
