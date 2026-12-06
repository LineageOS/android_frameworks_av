/*
**
** Copyright 2017, The Android Open Source Project
**
** Licensed under the Apache License, Version 2.0 (the "License");
** you may not use this file except in compliance with the License.
** You may obtain a copy of the License at
**
**     http://www.apache.org/licenses/LICENSE-2.0
**
** Unless required by applicable law or agreed to in writing, software
** distributed under the License is distributed on an "AS IS" BASIS,
** WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
** See the License for the specific language governing permissions and
** limitations under the License.
*/

#pragma once

#include "TrackBase.h"

#include <android/content/AttributionSourceState.h>
#include <media/AppOpsSession.h>
#include <cutils/ashmem.h>
#include <sys/mman.h>

namespace android {

// playback track
class MmapTrack : public TrackBase, public IAfMmapTrack {
public:
    MmapTrack(IAfThreadBase* thread,
                            const audio_attributes_t& attr,
                            uint32_t sampleRate,
                            audio_format_t format,
                            audio_channel_mask_t channelMask,
                            audio_session_t sessionId,
                            std::variant<audio_input_flags_t, audio_output_flags_t> flags,
                            bool isOut,
                            const android::content::AttributionSourceState& attributionSource,
                            pid_t creatorPid,
                            audio_port_handle_t portId = AUDIO_PORT_HANDLE_NONE);
    ~MmapTrack() override;

    status_t initCheck() const final;
    status_t start(
            AudioSystem::sync_event_t event, audio_session_t triggerSession) final;
    void stop() final;
    bool isFastTrack() const final { return false; }
    bool isDirect() const final { return true; }

    void appendDumpHeader(String8& result) const final;
    void appendDump(String8& result, bool active) const final;

                        // protected by MMapThread::mLock
    void setSilenced_l(bool silenced) final { mSilenced = silenced;
                                                       mSilencedNotified = false;}
                        // protected by MMapThread::mLock
    bool isSilenced_l() const final { return mSilenced; }
                        // protected by MMapThread::mLock
    bool getAndSetSilencedNotified_l() final { bool silencedNotified = mSilencedNotified;
                                                        mSilencedNotified = true;
                                                        return silencedNotified; }

    void populateControlBlock(android::media::SharedFileRegion* region) const final;

    std::string trackFlagsAsString() const final { return {}; }
private:
    DISALLOW_COPY_AND_ASSIGN(MmapTrack);

    class ControlBlock {
    public:
        virtual ~ControlBlock();

        status_t init();
        int64_t getReadCounter();
        int64_t getWriteCounter();
        const android::base::unique_fd& getFd() const { return mFd; }

        void toSharedFileRegion(android::media::SharedFileRegion* region) const;

    private:
        void reset();

        android::base::unique_fd mFd;
        audio_mmap_track_cblk_t* mControlBlock = nullptr;
    };

    // AudioBufferProvider interface
    virtual status_t getNextBuffer(AudioBufferProvider::Buffer* buffer);
    // releaseBuffer() not overridden

    // ExtendedAudioBufferProvider interface
    size_t framesReady() const final;
    int64_t framesReleased() const final;
    void onTimestamp(const ExtendedTimestamp &timestamp) final;

    bool isOffloaded() const final {
        return std::holds_alternative<audio_output_flags_t>(mFlags) &&
                (std::get<audio_output_flags_t>(mFlags) & AUDIO_OUTPUT_FLAG_COMPRESS_OFFLOAD)
                != 0;
    }

    const pid_t mPid;
    const uid_t mUid;
    const std::variant<audio_input_flags_t, audio_output_flags_t> mFlags;
    bool  mSilenced;            // protected by MMapThread::mLock
    bool  mSilencedNotified;    // protected by MMapThread::mLock
    std::unique_ptr<ControlBlock> mControlBlockHolder;
};  // end of Track

} // namespace android
