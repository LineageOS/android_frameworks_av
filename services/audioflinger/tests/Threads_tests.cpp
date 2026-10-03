/*
 * Copyright (C) 2026 The Android Open Source Project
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

#define LOG_TAG "AfThreads_tests"

// go/keep-sorted start
#include <atomic>
#include <chrono>
#include <com_android_media_audioserver.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <media/AidlConversionCppNdk.h>
#include <media/IPermissionProvider.h>
#include <system/audio.h>
#include <thread>
// go/keep-sorted end

#include <datapath/AudioHwDevice.h>
#include <datapath/AudioStreamIn.h>
#include <media/PatchBuilder.h>
#include <media/audiohal/EffectsFactoryHalInterface.h>
#include "IAfEffect.h"
#include "IAfPatchPanel.h"
#include "IAfThread.h"
#include "MelReporter.h"
#include "PatchCommandThread.h"
#include "PatchPanel.h"
#include "Threads.h"
#include "TrackBase.h"

namespace android {
namespace {

class FakePermissionProvider : public ::com::android::media::permission::IPermissionProvider {
public:
    error::BinderResult<std::vector<std::string>> getPackagesForUid(uid_t) const override {
        return std::vector<std::string>{};
    }
    error::BinderResult<bool> validateUidPackagePair(uid_t, const std::string&) const override {
        return true;
    }
    error::BinderResult<bool> checkPermission(
            ::com::android::media::permission::PermissionEnum, uid_t) const override {
        return true;
    }
    error::BinderResult<int32_t> getHighestTargetSdkForUid(uid_t) const override {
        return 10000;
    }
    error::BinderResult<bool> doesUidPermitPlaybackCapture(uid_t) const override {
        return true;
    }
    std::string dumpString() const override { return ""; }
};

class FakeThreadCallback : public IAfThreadCallback {
public:
    audio_utils::mutex& mutex() const override { return mMutex; }
    bool isNonOffloadableGlobalEffectEnabled_l() const override { return false; }
    audio_unique_id_t nextUniqueId(audio_unique_id_use_t /* use */) override { return 1; }
    bool btNrecIsOff() const override { return false; }
    float masterVolume_l() const override { return 1.0f; }
    bool masterMute_l() const override { return false; }
    float getMasterBalance_l() const override { return 0.0f; }
    audio_mode_t getMode() const override { return AUDIO_MODE_NORMAL; }
    bool isLowRamDevice() const override { return false; }
    bool isAudioPolicyReady() const override { return true; }
    uint32_t getScreenState() const override { return 0; }
    std::optional<media::AudioVibratorInfo> getDefaultVibratorInfo_l() const override {
        return std::nullopt;
    }
    const sp<IAfPatchPanel>& getPatchPanel() const override {
        static sp<IAfPatchPanel> patchPanel;
        return patchPanel;
    }
    const sp<MelReporter>& getMelReporter() const override {
        static sp<MelReporter> melReporter;
        return melReporter;
    }
    const std::shared_ptr<audio_utils::TimerQueue>& getTimerQueue() const override {
        return mTimerQueue;
    }
    const sp<EffectsFactoryHalInterface>& getEffectsFactoryHal() const override {
        static sp<EffectsFactoryHalInterface> effectsFactoryHal;
        return effectsFactoryHal;
    }
    sp<IAudioManager> getOrCreateAudioManager() override { return nullptr; }
    sp<media::IAudioManagerNative> getAudioManagerNative() const override { return nullptr; }
    bool updateOrphanEffectChains(const sp<IAfEffectModule>& /* effect */) override {
        return false;
    }
    status_t moveEffectChain_ll(audio_session_t /* sessionId */,
            IAfThreadBase* /* srcThread */, IAfThreadBase* /* dstThread */,
            IAfEffectChain* /* srcChain */ = nullptr) override { return NO_ERROR; }
    status_t tryMoveEffectChain(
            audio_session_t /* sessionId */,
            const sp<IAfThreadBase>& /* dstThread */) override { return NO_ERROR; }
    sp<audioflinger::SyncEvent> createSyncEvent(AudioSystem::sync_event_t /* type */,
            audio_session_t /* triggerSession */,
            audio_session_t /* listenerSession */,
            const audioflinger::SyncEventCallback& /* callBack */,
            const wp<IAfTrackBase>& /* cookie */) override { return nullptr; }
    void ioConfigChanged(audio_io_config_event_t /* event */,
            const sp<AudioIoDescriptor>& /* ioDesc */,
            pid_t /* pid */ = 0) override {}
    void onNonOffloadableGlobalEffectEnable() override {}
    void onSupportedLatencyModesChanged(audio_io_handle_t /* output */,
            const std::vector<audio_latency_mode_t>& /* modes */) override {}
    void onHardError(audio_io_handle_t /* output */) override {}
    const ::com::android::media::permission::IPermissionProvider& getPermissionProvider() override {
        return mPermissionProvider;
    }
    media::IAudioPolicyService::HardeningOverride getHardeningOverride() const override {
        return media::IAudioPolicyService::HardeningOverride::DEFAULT;
    }
    bool hasAlreadyCaptured(uid_t /* uid */) const override { return false; }
    bool isPrimary(const AudioHwDevice* /* device */) const override { return false; }

private:
    mutable audio_utils::mutex mMutex{audio_utils::MutexOrder::kAudioFlinger_Mutex};
    std::shared_ptr<audio_utils::TimerQueue> mTimerQueue =
            std::make_shared<audio_utils::TimerQueue>();
    FakePermissionProvider mPermissionProvider;
};

class FakePatchPanel : public IAfPatchPanel {
public:
    status_t listAudioPorts_l(unsigned int*, struct audio_port*) override { return NO_ERROR; }
    status_t getAudioPort_l(struct audio_port_v7*) override { return NO_ERROR; }
    status_t createAudioPatch_l(
            const struct audio_patch* /*patch*/,
            audio_patch_handle_t* handle,
            bool /*endpointPatch*/ = false) override {
        if (handle != nullptr) {
            *handle = ++mNextHandle;
            return NO_ERROR;
        }
        return BAD_VALUE;
    }
    status_t releaseAudioPatch_l(audio_patch_handle_t /*handle*/) override {
        return NO_ERROR;
    }
    status_t listAudioPatches_l(unsigned int*, struct audio_patch*) override { return NO_ERROR; }
    status_t getDownstreamSoftwarePatches(audio_io_handle_t,
            std::vector<SoftwarePatch>*) const override { return NO_ERROR; }
    void notifyStreamOpened(AudioHwDevice*, audio_io_handle_t, struct audio_patch*) override {}
    void notifyStreamClosed(audio_io_handle_t) override {}
    void dump(int) const override {}
    const std::map<audio_patch_handle_t, Patch>& patches_l() const override { return mPatches; }
    status_t getLatencyMs_l(audio_patch_handle_t, double*) const override { return NO_ERROR; }
    void closeThreadInternal_l(const sp<IAfThreadBase>&) const override {}
    status_t getAudioMixPort_l(const struct audio_port_v7*, struct audio_port_v7*,
            int32_t) override { return NO_ERROR; }

    audio_patch_handle_t mNextHandle = 1000;
    std::map<audio_patch_handle_t, Patch> mPatches;
};

class FakeStreamOutHal : public StreamOutHalInterface {
public:
    status_t close() override { return NO_ERROR; }
    status_t getBufferSize(size_t *size) override {
        if (size) *size = 4096;
        return NO_ERROR;
    }
    status_t getAudioProperties(audio_config_base_t *configBase) override {
        if (configBase) {
            configBase->sample_rate = 48000;
            configBase->channel_mask = AUDIO_CHANNEL_OUT_STEREO;
            configBase->format = AUDIO_FORMAT_PCM_16_BIT;
        }
        return NO_ERROR;
    }
    status_t setParameters(const String8&) override { return NO_ERROR; }
    status_t getParameters(const String8&, String8 *values) override {
        if (values) *values = String8("");
        return NO_ERROR;
    }
    status_t getFrameSize(size_t *size) override {
        if (size) *size = 4;
        return NO_ERROR;
    }
    status_t addEffect(sp<EffectHalInterface>) override { return NO_ERROR; }
    status_t removeEffect(sp<EffectHalInterface>) override { return NO_ERROR; }
    status_t standby() override { return NO_ERROR; }
    status_t dump(int, const Vector<String16>&) override { return NO_ERROR; }
    status_t start() override { return NO_ERROR; }
    status_t stop() override { return NO_ERROR; }
    status_t createMmapBuffer(int32_t, struct audio_mmap_buffer_info*) override {
        return NO_ERROR;
    }
    status_t getMmapPosition(struct audio_mmap_position*) override { return NO_ERROR; }
    status_t setHalThreadPriority(int) override { return NO_ERROR; }
    status_t legacyCreateAudioPatch(const struct audio_port_config&,
                                    std::optional<audio_source_t>,
                                    audio_devices_t) override {
        return NO_ERROR;
    }
    status_t legacyReleaseAudioPatch() override { return NO_ERROR; }

    status_t getLatency(uint32_t *latency) override {
        if (latency) *latency = 10;
        return NO_ERROR;
    }
    status_t setVolume(float, float) override { return NO_ERROR; }
    status_t selectPresentation(int, int) override { return NO_ERROR; }
    status_t write(const void*, size_t bytes, size_t* written) override {
        if (written) *written = bytes;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        return NO_ERROR;
    }
    status_t getRenderPosition(uint64_t *dspFrames) override {
        if (dspFrames) *dspFrames = 0;
        return NO_ERROR;
    }
    status_t setCallback(wp<StreamOutHalInterfaceCallback>) override { return NO_ERROR; }
    status_t supportsPauseAndResume(bool *supportsPause, bool *supportsResume) override {
        if (supportsPause) *supportsPause = false;
        if (supportsResume) *supportsResume = false;
        return NO_ERROR;
    }
    status_t pause() override { return NO_ERROR; }
    status_t resume() override { return NO_ERROR; }
    status_t supportsDrain(bool *supportsDrain) override {
        if (supportsDrain) *supportsDrain = false;
        return NO_ERROR;
    }
    status_t drain(bool) override { return NO_ERROR; }
    status_t flush() override { return NO_ERROR; }
    status_t getPresentationPosition(uint64_t *frames, struct timespec *timestamp) override {
        if (frames) *frames = 1234;
        if (timestamp) {
            timestamp->tv_sec = 1;
            timestamp->tv_nsec = 500000;
        }
        return NO_ERROR;
    }
    status_t presentationComplete() override { return NO_ERROR; }
    status_t updateSourceMetadata(const SourceMetadata&) override { return NO_ERROR; }
    status_t getDualMonoMode(audio_dual_mono_mode_t*) override { return NO_ERROR; }
    status_t setDualMonoMode(audio_dual_mono_mode_t) override { return NO_ERROR; }
    status_t getAudioDescriptionMixLevel(float*) override { return NO_ERROR; }
    status_t setAudioDescriptionMixLevel(float) override { return NO_ERROR; }
    status_t getPlaybackRateParameters(audio_playback_rate_t* playbackRate) override {
        if (playbackRate) *playbackRate = AUDIO_PLAYBACK_RATE_INITIALIZER;
        return NO_ERROR;
    }
    status_t setPlaybackRateParameters(const audio_playback_rate_t&) override { return NO_ERROR; }
    status_t setEventCallback(const sp<StreamOutHalInterfaceEventCallback>&) override {
        return NO_ERROR;
    }
    status_t setLatencyMode(audio_latency_mode_t) override { return NO_ERROR; }
    status_t getRecommendedLatencyModes(std::vector<audio_latency_mode_t>*) override {
        return NO_ERROR;
    }
    status_t setLatencyModeCallback(
            const sp<StreamOutHalInterfaceLatencyModeCallback>&) override {
        return NO_ERROR;
    }
    status_t exit() override { return NO_ERROR; }
};

class FakeStreamInHal : public StreamInHalInterface {
public:
    status_t close() override { return NO_ERROR; }
    status_t getBufferSize(size_t *size) override {
        if (size) *size = 4096;
        return NO_ERROR;
    }
    status_t getAudioProperties(audio_config_base_t *configBase) override {
        if (configBase) {
            configBase->sample_rate = 48000;
            configBase->channel_mask = AUDIO_CHANNEL_IN_STEREO;
            configBase->format = AUDIO_FORMAT_PCM_16_BIT;
        }
        return NO_ERROR;
    }
    status_t setParameters(const String8&) override { return NO_ERROR; }
    status_t getParameters(const String8&, String8 *values) override {
        if (values) *values = String8("");
        return NO_ERROR;
    }
    status_t getFrameSize(size_t *size) override {
        if (size) *size = 4;
        return NO_ERROR;
    }
    status_t addEffect(sp<EffectHalInterface>) override { return NO_ERROR; }
    status_t removeEffect(sp<EffectHalInterface>) override { return NO_ERROR; }
    status_t standby() override { return NO_ERROR; }
    status_t dump(int, const Vector<String16>&) override { return NO_ERROR; }
    status_t start() override { return NO_ERROR; }
    status_t stop() override { return NO_ERROR; }
    status_t createMmapBuffer(int32_t, struct audio_mmap_buffer_info*) override {
        return NO_ERROR;
    }
    status_t getMmapPosition(struct audio_mmap_position*) override { return NO_ERROR; }
    status_t setHalThreadPriority(int) override { return NO_ERROR; }
    status_t legacyCreateAudioPatch(const struct audio_port_config&,
                                    std::optional<audio_source_t>,
                                    audio_devices_t) override {
        return NO_ERROR;
    }
    status_t legacyReleaseAudioPatch() override { return NO_ERROR; }

    status_t setGain(float) override { return NO_ERROR; }
    status_t read(void*, size_t bytes, size_t* read) override {
        if (read) *read = bytes;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        return NO_ERROR;
    }
    status_t getInputFramesLost(uint32_t *framesLost) override {
        if (framesLost) *framesLost = 0;
        return NO_ERROR;
    }
    status_t getCapturePosition(int64_t *frames, int64_t *time) override {
        if (frames) *frames = 5678;
        if (time) *time = 123456789;
        return NO_ERROR;
    }
    status_t getActiveMicrophones(std::vector<MicrophoneInfoHal>*) override { return NO_ERROR; }
    status_t setPreferredMicrophoneDirection(audio_microphone_direction_t) override {
        return NO_ERROR;
    }
    status_t setPreferredMicrophoneFieldDimension(float) override { return NO_ERROR; }
    status_t updateSinkMetadata(const SinkMetadata&) override { return NO_ERROR; }
};

class FakeAudioStreamOut : public AudioStreamOut {
  public:
    FakeAudioStreamOut(AudioHwDevice* dev, audio_output_flags_t flags) : AudioStreamOut(dev) {
        this->flags = flags;
        mHalFormatHasProportionalFrames = true;
        mHalFrameSize = 4;
    }
    size_t getFrameSize() const override { return 4; }
    status_t getPresentationPosition(uint64_t* frames, struct timespec* timestamp) override {
        if (stream == nullptr) return NO_INIT;
        return stream->getPresentationPosition(frames, timestamp);
    }
};

class FakeAudioStreamIn : public AudioStreamIn {
public:
    FakeAudioStreamIn(AudioHwDevice *dev, audio_input_flags_t flags)
        : AudioStreamIn(dev, flags) {
        mHalFormatHasProportionalFrames = true;
        mHalFrameSize = 4;
    }
    size_t getFrameSize() const override { return 4; }
};

class FakeDeviceHal : public DeviceHalInterface {
public:
    status_t getAudioPorts(std::vector<media::audio::common::AudioPort>*) override {
        return NO_ERROR;
    }
    status_t getAudioRoutes(std::vector<media::AudioRoute>*) override { return NO_ERROR; }
    status_t getSupportedModes(std::vector<media::audio::common::AudioMode>*) override {
        return NO_ERROR;
    }
    status_t getSupportedDevices(uint32_t*) override { return NO_ERROR; }
    status_t initCheck() override { return NO_ERROR; }
    status_t setVoiceVolume(float) override { return NO_ERROR; }
    status_t setMasterVolume(float) override { return NO_ERROR; }
    status_t getMasterVolume(float*) override { return NO_ERROR; }
    status_t setMode(audio_mode_t) override { return NO_ERROR; }
    status_t setMicMute(bool) override { return NO_ERROR; }
    status_t getMicMute(bool*) override { return NO_ERROR; }
    status_t setMasterMute(bool) override { return NO_ERROR; }
    status_t getMasterMute(bool*) override { return NO_ERROR; }
    status_t setParameters(const String8&) override { return NO_ERROR; }
    status_t getParameters(const String8&, String8*) override { return NO_ERROR; }
    status_t getInputBufferSize(struct audio_config*, size_t*) override { return NO_ERROR; }
    status_t openOutputStream(audio_io_handle_t, audio_devices_t, audio_output_flags_t,
                              struct audio_config*, const char*, sp<StreamOutHalInterface>*,
                              const std::vector<playback_track_metadata_v7_t>& = {},
                              int32_t = 0) override { return NO_ERROR; }
    status_t openInputStream(audio_io_handle_t, audio_devices_t, struct audio_config*,
                             audio_input_flags_t, const char*, audio_source_t, audio_devices_t,
                             const char*, sp<StreamInHalInterface>*, int32_t = 0) override {
        return NO_ERROR;
    }
    status_t supportsAudioPatches(bool *supportsPatches) override {
        if (supportsPatches) *supportsPatches = false;
        return NO_ERROR;
    }
    status_t createAudioPatch(unsigned int, const struct audio_port_config*,
                              unsigned int, const struct audio_port_config*,
                              audio_patch_handle_t*) override { return NO_ERROR; }
    status_t releaseAudioPatch(audio_patch_handle_t) override { return NO_ERROR; }
    status_t getAudioPort(struct audio_port*) override { return NO_ERROR; }
    status_t getAudioPort(struct audio_port_v7*) override { return NO_ERROR; }
    status_t setAudioPortConfig(const struct audio_port_config*) override { return NO_ERROR; }
    status_t getMicrophones(std::vector<audio_microphone_characteristic_t>*) override {
        return NO_ERROR;
    }
    status_t addDeviceEffect(const struct audio_port_config*, sp<EffectHalInterface>) override {
        return NO_ERROR;
    }
    status_t removeDeviceEffect(const struct audio_port_config*, sp<EffectHalInterface>) override {
        return NO_ERROR;
    }
    status_t getMmapPolicyInfos(media::audio::common::AudioMMapPolicyType,
                                std::vector<media::audio::common::AudioMMapPolicyInfo>*) override {
        return NO_ERROR;
    }
    int32_t getAAudioMixerBurstCount() override { return 0; }
    int32_t getAAudioHardwareBurstMinUsec() override { return 0; }
    status_t supportsBluetoothVariableLatency(bool *supports) override {
        if (supports) *supports = false;
        return NO_ERROR;
    }
    status_t setConnectedState(const struct audio_port_v7*, bool) override { return NO_ERROR; }
    status_t setSimulateDeviceConnections(bool) override { return NO_ERROR; }
    error::Result<audio_hw_sync_t> getHwAvSync() override { return 0; }
    status_t dump(int, const Vector<String16>&) override { return NO_ERROR; }
    status_t getSoundDoseInterface(const std::string&, ::ndk::SpAIBinder*) override {
        return INVALID_OPERATION;
    }
    status_t prepareToDisconnectExternalDevice(const struct audio_port_v7*) override {
        return NO_ERROR;
    }
    status_t getAudioMixPort(const struct audio_port_v7*, struct audio_port_v7*,
                             int32_t) override { return NO_ERROR; }
    status_t getFlushFromFrameSupport(
            const media::audio::common::AudioPortConfig&,
            media::audio::common::FlushFromFrameSupport*) const override { return NO_ERROR; }
};

} // namespace


TEST(AfThreadsTest, MmapPlaybackThreadParametersAndPositionInvalidAndUninitialized) {
    sp<FakeDeviceHal> fakeDeviceHal = sp<FakeDeviceHal>::make();
    auto hwDev = std::make_unique<AudioHwDevice>(
            1, "primary", fakeDeviceHal, static_cast<AudioHwDevice::Flags>(0));
    sp<FakeThreadCallback> callback = sp<FakeThreadCallback>::make();
    sp<FakeStreamOutHal> streamOutHal = sp<FakeStreamOutHal>::make();

    auto output = std::make_unique<AudioStreamOut>(hwDev.get());
    output->stream = streamOutHal;
    output->flags = AUDIO_OUTPUT_FLAG_MMAP_NOIRQ;
    auto timerQueue = std::make_shared<audio_utils::TimerQueue>();

    sp<MmapPlaybackThread> playbackThread = sp<MmapPlaybackThread>::make(
            callback, 1 /* id */, hwDev.get(), output.get(), true /* systemReady */, timerQueue);

    uint64_t position = 0;
    int64_t timeNanos = 0;

    // 1. Initialized stream with invalid pointer arguments -> BAD_VALUE
    EXPECT_EQ(BAD_VALUE, playbackThread->getObservablePosition(nullptr, &timeNanos));
    EXPECT_EQ(BAD_VALUE, playbackThread->getObservablePosition(&position, nullptr));
    EXPECT_EQ(BAD_VALUE, playbackThread->getObservablePosition(nullptr, nullptr));

    // 2. Initialized stream with invalid rate parameters -> BAD_VALUE
    media::audio::common::AudioPlaybackRate invalidRate;
    invalidRate.speed = -1000.0f;
    invalidRate.pitch = -1000.0f;
    invalidRate.fallbackMode =
            static_cast<media::audio::common::AudioPlaybackRate::TimestretchFallbackMode>(-1);
    invalidRate.timestretchMode =
            media::audio::common::AudioPlaybackRate::TimestretchMode::DEFAULT;
    // TODO implement parameter validation
    // EXPECT_EQ(BAD_VALUE, playbackThread->setPlaybackParameters(invalidRate));

    // 3. Initialized stream with valid rate parameters -> NO_ERROR
    media::audio::common::AudioPlaybackRate validRate;
    validRate.speed = 1.0f;
    validRate.pitch = 1.0f;
    validRate.fallbackMode =
            media::audio::common::AudioPlaybackRate::TimestretchFallbackMode::MUTE;
    validRate.timestretchMode =
            media::audio::common::AudioPlaybackRate::TimestretchMode::DEFAULT;
    EXPECT_EQ(NO_ERROR, playbackThread->setPlaybackParameters(validRate));

    media::audio::common::AudioPlaybackRate getRate;
    EXPECT_EQ(NO_ERROR, playbackThread->getPlaybackParameters(&getRate));

    // 4. Clear output stream (simulating closed / uninitialized stream)
    AudioStreamOut* cleared = static_cast<IAfThreadBase*>(playbackThread.get())->clearOutput();
    EXPECT_EQ(output.get(), cleared);

    // 5. Uninitialized stream -> NO_INIT (or BAD_VALUE if null args)
    EXPECT_EQ(NO_INIT, playbackThread->getObservablePosition(&position, &timeNanos));
    EXPECT_EQ(BAD_VALUE, playbackThread->getObservablePosition(nullptr, &timeNanos));
    EXPECT_EQ(BAD_VALUE, playbackThread->getObservablePosition(&position, nullptr));
    EXPECT_EQ(BAD_VALUE, playbackThread->getObservablePosition(nullptr, nullptr));

    EXPECT_EQ(NO_INIT, playbackThread->setPlaybackParameters(validRate));
    EXPECT_EQ(NO_INIT, playbackThread->setPlaybackParameters(invalidRate));
    EXPECT_EQ(NO_INIT, playbackThread->getPlaybackParameters(&getRate));

    playbackThread->exit();
}

TEST(AfThreadsTest, MmapPlaybackThreadStreamNullUnderOutput) {
    sp<FakeDeviceHal> fakeDeviceHal = sp<FakeDeviceHal>::make();
    auto hwDev = std::make_unique<AudioHwDevice>(
            1, "primary", fakeDeviceHal, static_cast<AudioHwDevice::Flags>(0));
    sp<FakeThreadCallback> callback = sp<FakeThreadCallback>::make();
    sp<FakeStreamOutHal> streamOutHal = sp<FakeStreamOutHal>::make();

    auto output = std::make_unique<AudioStreamOut>(hwDev.get());
    output->stream = streamOutHal;
    output->flags = AUDIO_OUTPUT_FLAG_MMAP_NOIRQ;
    auto timerQueue = std::make_shared<audio_utils::TimerQueue>();

    sp<MmapPlaybackThread> playbackThread = sp<MmapPlaybackThread>::make(
            callback, 2 /* id */, hwDev.get(), output.get(), true /* systemReady */, timerQueue);

    // Simulate mOutput != nullptr but mOutput->stream == nullptr
    output->stream = nullptr;

    media::audio::common::AudioPlaybackRate validRate;
    validRate.speed = 1.0f;
    validRate.pitch = 1.0f;
    validRate.fallbackMode =
            media::audio::common::AudioPlaybackRate::TimestretchFallbackMode::MUTE;
    validRate.timestretchMode =
            media::audio::common::AudioPlaybackRate::TimestretchMode::DEFAULT;
    media::audio::common::AudioPlaybackRate getRate;

    EXPECT_EQ(NO_INIT, playbackThread->setPlaybackParameters(validRate));
    EXPECT_EQ(NO_INIT, playbackThread->getPlaybackParameters(&getRate));

    uint64_t position = 0;
    int64_t timeNanos = 0;
    EXPECT_EQ(NO_INIT, playbackThread->getObservablePosition(&position, &timeNanos));

    static_cast<IAfThreadBase*>(playbackThread.get())->clearOutput();
    playbackThread->exit();
}

TEST(AfThreadsTest, MmapCaptureThreadParametersAndPositionInvalidAndUninitialized) {
    sp<FakeDeviceHal> fakeDeviceHal = sp<FakeDeviceHal>::make();
    auto hwDev = std::make_unique<AudioHwDevice>(
            1, "primary", fakeDeviceHal, static_cast<AudioHwDevice::Flags>(0));
    sp<FakeThreadCallback> callback = sp<FakeThreadCallback>::make();
    sp<FakeStreamInHal> streamInHal = sp<FakeStreamInHal>::make();

    auto input = std::make_unique<AudioStreamIn>(hwDev.get(), AUDIO_INPUT_FLAG_MMAP_NOIRQ);
    input->stream = streamInHal;

    sp<MmapCaptureThread> captureThread = sp<MmapCaptureThread>::make(
            callback, 3 /* id */, hwDev.get(), input.get(), true /* systemReady */);

    uint64_t position = 0;
    int64_t timeNanos = 0;

    // 1. Initialized stream with invalid pointer arguments -> BAD_VALUE
    EXPECT_EQ(BAD_VALUE, captureThread->getObservablePosition(nullptr, &timeNanos));
    EXPECT_EQ(BAD_VALUE, captureThread->getObservablePosition(&position, nullptr));
    EXPECT_EQ(BAD_VALUE, captureThread->getObservablePosition(nullptr, nullptr));

    // 2. Initialized stream with valid arguments -> NO_ERROR
    EXPECT_EQ(NO_ERROR, captureThread->getObservablePosition(&position, &timeNanos));

    // 3. Clear input stream (simulating closed / uninitialized stream)
    AudioStreamIn* cleared = static_cast<IAfThreadBase*>(captureThread.get())->clearInput();
    EXPECT_EQ(input.get(), cleared);

    // 4. Uninitialized stream -> NO_INIT (or BAD_VALUE if null args)
    EXPECT_EQ(NO_INIT, captureThread->getObservablePosition(&position, &timeNanos));
    EXPECT_EQ(BAD_VALUE, captureThread->getObservablePosition(nullptr, &timeNanos));
    EXPECT_EQ(BAD_VALUE, captureThread->getObservablePosition(&position, nullptr));
    EXPECT_EQ(BAD_VALUE, captureThread->getObservablePosition(nullptr, nullptr));

    captureThread->exit();
}

using namespace std::chrono_literals;

class FakePatchPeer : public IAfPatchTrackBase, public PatchProxyBufferProvider {
public:
    explicit FakePatchPeer(uint8_t tag = 0xAA) : mTag(tag) {
        memset(mBufferData, tag, sizeof(mBufferData));
    }

    void setPeerTimeout(std::chrono::nanoseconds timeout) override { mTimeout = timeout; }
    void setPeerProxy(const sp<IAfPatchTrackBase>& proxy, bool holdReference) override {
        mPeer = holdReference ? proxy : nullptr;
        mHoldReference = holdReference;
    }
    void clearPeerProxy() override {
        mPeer.clear();
        mHoldReference = false;
    }
    PatchProxyBufferProvider* asPatchProxyBufferProvider() override { return this; }
    bool producesBufferOnDemand() const override { return mProducesBufferOnDemand; }
    status_t obtainBuffer(Proxy::Buffer* buffer, const struct timespec* = nullptr) override {
        buffer->mFrameCount = mFrameCountToReturn;
        buffer->mRaw = mBufferData;
        return NO_ERROR;
    }
    void releaseBuffer(Proxy::Buffer* buffer) override {
        buffer->mFrameCount = 0;
        buffer->mRaw = nullptr;
    }

    uint8_t tag() const { return mTag; }
    const void* bufferData() const { return mBufferData; }

    std::chrono::nanoseconds mTimeout{0};
    sp<IAfPatchTrackBase> mPeer;
    bool mHoldReference = false;
    bool mProducesBufferOnDemand = false;
    size_t mFrameCountToReturn = 128;
    uint8_t mTag;
    uint8_t mBufferData[512];
};

class TestPatchTrackBase : public PatchTrackBase {
public:
    TestPatchTrackBase() : PatchTrackBase(nullptr, nullptr, 0ns) {}
    sp<IAfPatchTrackBase> getPeerTrack() const { return getPeerProxyPair().first; }
    bool hasPeerReferenceHold() const {
        audio_utils::lock_guard _l(mPeerMutex);
        return mPeerReferenceHold != nullptr;
    }
    const struct timespec& getPeerTimeout() const { return mPeerTimeout; }
    status_t obtainBuffer(Proxy::Buffer* buffer, const struct timespec* = nullptr) override {
        buffer->mFrameCount = 64;
        buffer->mRaw = mBufferData;
        return NO_ERROR;
    }
    void releaseBuffer(Proxy::Buffer* buffer) override {
        buffer->mFrameCount = 0;
        buffer->mRaw = nullptr;
    }

    status_t getNextBuffer(AudioBufferProvider::Buffer* buffer) {
        const auto [peerTrack, peerProxy] = pinActiveBufferPeer();
        if (peerProxy == nullptr) {
            buffer->frameCount = 0;
            buffer->raw = nullptr;
            return NO_INIT;
        }
        Proxy::Buffer buf;
        buf.mFrameCount = buffer->frameCount;
        buf.mRaw = nullptr;
        status_t status = peerProxy->obtainBuffer(&buf, &mPeerTimeout);
        buffer->frameCount = buf.mFrameCount;
        buffer->raw = buf.mRaw;
        if (buf.mFrameCount == 0 || status != NO_ERROR) {
            unpinActiveBufferPeer();
        }
        return status;
    }

    void releaseBuffer(AudioBufferProvider::Buffer* buffer) {
        const auto [peerTrack, peerProxy] = unpinActiveBufferPeer();
        if (peerProxy != nullptr) {
            Proxy::Buffer buf;
            buf.mFrameCount = buffer->frameCount;
            buf.mRaw = buffer->raw;
            peerProxy->releaseBuffer(&buf);
        }
        buffer->frameCount = 0;
        buffer->raw = nullptr;
    }

    uint8_t mBufferData[512]{};
};

inline void assertBufferReset(const AudioBufferProvider::Buffer& buffer) {
    EXPECT_EQ(0u, buffer.frameCount);
    EXPECT_EQ(nullptr, buffer.raw);
}

inline void assertGetNextBufferReturnsNoInit(TestPatchTrackBase& track,
                                             size_t requestedFrames = 128) {
    AudioBufferProvider::Buffer buffer{};
    buffer.frameCount = requestedFrames;
    buffer.raw = reinterpret_cast<void*>(0x1234);
    EXPECT_EQ(NO_INIT, track.getNextBuffer(&buffer));
    assertBufferReset(buffer);
    track.releaseBuffer(&buffer);
}

template <typename T>
void assertGetNextBufferReturnsNoInit(const sp<T>& track, size_t requestedFrames = 128) {
    AudioBufferProvider::Buffer buffer{};
    buffer.frameCount = requestedFrames;
    buffer.raw = reinterpret_cast<void*>(0x1234);
    EXPECT_EQ(NO_INIT, track->getNextBuffer(&buffer));
    assertBufferReset(buffer);
    track->releaseBuffer(&buffer);
}

struct ConnectedPatchTrackPair {
    sp<TestPatchTrackBase> recordTrack = sp<TestPatchTrackBase>::make();
    sp<TestPatchTrackBase> patchTrack = sp<TestPatchTrackBase>::make();

    ConnectedPatchTrackPair() {
        recordTrack->setPeerProxy(patchTrack, false /*holdReference*/);
        patchTrack->setPeerProxy(recordTrack, true /*holdReference*/);
    }

    void verifyInitialConnection() const {
        EXPECT_FALSE(recordTrack->hasPeerReferenceHold())
                << "recordTrack should not hold strong reference";
        EXPECT_TRUE(patchTrack->hasPeerReferenceHold())
                << "patchTrack should hold strong reference";
        EXPECT_NE(recordTrack->getPeerTrack(), nullptr)
                << "recordTrack should have valid peer track initially";
        EXPECT_NE(patchTrack->getPeerTrack(), nullptr)
                << "patchTrack should have valid peer track initially";
    }
};

TEST(AfTracksTest, PatchTrackBaseDeterministicLifecycle) {
    TestPatchTrackBase track;

    // 1. Initial disconnected state
    EXPECT_EQ(track.getPeerTrack(), nullptr)
            << "Initial peer track should be null";
    EXPECT_FALSE(track.hasPeerReferenceHold())
            << "Should not hold strong reference initially";
    EXPECT_FALSE(track.producesBufferOnDemand())
            << "Default producesBufferOnDemand should be false";
    EXPECT_EQ(track.asPatchProxyBufferProvider(), &track)
            << "Proxy buffer provider pointer should match track instance";

    assertGetNextBufferReturnsNoInit(track);

    // 2. Timeout configuration
    track.setPeerTimeout(50ms);
    EXPECT_EQ(0, track.getPeerTimeout().tv_sec)
            << "Peer timeout seconds mismatch";
    EXPECT_EQ(50'000'000, track.getPeerTimeout().tv_nsec)
            << "Peer timeout nanoseconds mismatch";

    // 3. Buffer obtainment with peer1
    sp<FakePatchPeer> peer1 = sp<FakePatchPeer>::make(0x11);
    track.setPeerProxy(peer1, true /* holdReference */);
    EXPECT_EQ(peer1, track.getPeerTrack())
            << "Peer track should match peer1";
    EXPECT_TRUE(track.hasPeerReferenceHold())
            << "Should hold strong reference when holdReference=true";

    AudioBufferProvider::Buffer buffer{};
    buffer.frameCount = 128;
    EXPECT_EQ(NO_ERROR, track.getNextBuffer(&buffer))
            << "getNextBuffer should succeed with valid peer";
    EXPECT_EQ(128u, buffer.frameCount)
            << "getNextBuffer returned unexpected frameCount";
    EXPECT_EQ(peer1->bufferData(), buffer.raw)
            << "Buffer raw pointer should point to peer1 data";

    // 4. Simulated concurrent disconnection during buffer usage
    track.clearPeerProxy();
    EXPECT_EQ(nullptr, track.getPeerTrack())
            << "Peer track should be null after clearPeerProxy";
    EXPECT_FALSE(track.hasPeerReferenceHold())
            << "Strong reference hold should be cleared";

    // 5. Safe releaseBuffer() after clearing peer
    track.releaseBuffer(&buffer);
    assertBufferReset(buffer);

    // 6. NO_INIT return on subsequent requests
    assertGetNextBufferReturnsNoInit(track);

    // 7. Dynamic peer hot-swapping (peer1 -> peer2)
    track.setPeerProxy(peer1, false /* holdReference */);
    EXPECT_EQ(peer1, track.getPeerTrack())
            << "Peer track should be hot-swapped to peer1";
    EXPECT_FALSE(track.hasPeerReferenceHold())
            << "Should not hold strong reference when holdReference=false";

    sp<FakePatchPeer> peer2 = sp<FakePatchPeer>::make(0x22);
    track.setPeerProxy(peer2, true /* holdReference */);
    EXPECT_EQ(peer2, track.getPeerTrack())
            << "Peer track should be hot-swapped to peer2";
    EXPECT_TRUE(track.hasPeerReferenceHold())
            << "Should hold strong reference to peer2";

    buffer.frameCount = 64;
    EXPECT_EQ(NO_ERROR, track.getNextBuffer(&buffer))
            << "getNextBuffer should succeed with peer2";
    EXPECT_EQ(128u, buffer.frameCount)
            << "getNextBuffer returned unexpected frameCount with peer2";
    EXPECT_EQ(peer2->bufferData(), buffer.raw)
            << "Buffer raw pointer should point to peer2 data";
    track.releaseBuffer(&buffer);
    assertBufferReset(buffer);

    // 8. Nullptr clearing
    track.setPeerProxy(nullptr, true);
    EXPECT_EQ(nullptr, track.getPeerTrack())
            << "Peer track should be null after setPeerProxy(nullptr)";
    EXPECT_FALSE(track.hasPeerReferenceHold())
            << "Strong reference hold should be cleared after setPeerProxy(nullptr)";

    assertGetNextBufferReturnsNoInit(track);
}

TEST(AfTracksTest, PatchTrackBaseUnidirectionalDAGLifecycle) {
    auto recordTrack = sp<FakePatchPeer>::make();
    auto patchTrack = sp<TestPatchTrackBase>::make();

    // Setup unidirectional references:
    // recordTrack does not hold patchTrack
    recordTrack->setPeerProxy(patchTrack, false /*holdReference*/);
    EXPECT_FALSE(recordTrack->mHoldReference)
            << "recordTrack should not hold strong reference to patchTrack";

    // patchTrack holds recordTrack
    patchTrack->setPeerProxy(recordTrack, true /*holdReference*/);
    EXPECT_TRUE(patchTrack->hasPeerReferenceHold())
            << "patchTrack should hold strong reference to recordTrack";
    EXPECT_EQ(patchTrack->getPeerTrack(), recordTrack)
            << "patchTrack peer should be recordTrack";

    // Even if recordTrack endpoint drops its own reference:
    // recordTrack is kept alive by patchTrack
    wp<FakePatchPeer> weakRecord = recordTrack;
    recordTrack.clear();
    EXPECT_NE(weakRecord.promote(), nullptr)
            << "recordTrack should remain alive pinned by patchTrack strong reference hold";
    EXPECT_EQ(patchTrack->getPeerTrack(), weakRecord.promote())
            << "patchTrack peer should still be valid promoted recordTrack";

    // When patchTrack is destroyed, recordTrack is dropped cleanly without cycle
    patchTrack.clear();
    EXPECT_EQ(weakRecord.promote(), nullptr)
            << "recordTrack should be deallocated without retain cycle when patchTrack drops it";
}

TEST(AfTracksTest, PatchTrackBaseReverseTeardownNoUseAfterFree) {
    ConnectedPatchTrackPair pair;
    pair.verifyInitialConnection();

    // Verify buffer obtainment before teardown
    AudioBufferProvider::Buffer buffer{};
    buffer.frameCount = 64;
    EXPECT_EQ(NO_ERROR, pair.recordTrack->getNextBuffer(&buffer))
            << "getNextBuffer should succeed before peer teardown";
    EXPECT_EQ(64u, buffer.frameCount);
    EXPECT_NE(nullptr, buffer.raw);
    pair.recordTrack->releaseBuffer(&buffer);
    assertBufferReset(buffer);

    // Teardown patchTrack first (reverse teardown order)
    pair.patchTrack->clearPeerProxy();
    wp<TestPatchTrackBase> weakPatch = pair.patchTrack;
    pair.patchTrack.clear();

    // patchTrack should be completely destroyed now because recordTrack held only wp
    EXPECT_EQ(weakPatch.promote(), nullptr)
            << "patchTrack should be destroyed because recordTrack held only a weak reference";

    // Calling getNextBuffer on recordTrack when peer is destroyed must safely return NO_INIT
    // without crashing or triggering Use-After-Free
    assertGetNextBufferReturnsNoInit(*pair.recordTrack);

    // Calling clearPeerProxy on recordTrack must be safe and idempotent
    pair.recordTrack->clearPeerProxy();
    EXPECT_EQ(pair.recordTrack->getPeerTrack(), nullptr)
            << "getPeerTrack should return nullptr after clearPeerProxy";
}

TEST(AfTracksTest, PatchTrackBaseTeardownBetweenGetNextBufferAndReleaseBuffer) {
    ConnectedPatchTrackPair pair;
    pair.verifyInitialConnection();

    // 1. Obtain buffer from patchTrack while peer is alive
    AudioBufferProvider::Buffer buffer{};
    buffer.frameCount = 64;
    EXPECT_EQ(NO_ERROR, pair.recordTrack->getNextBuffer(&buffer))
            << "getNextBuffer should succeed when peer is alive";
    EXPECT_EQ(64u, buffer.frameCount);
    EXPECT_NE(nullptr, buffer.raw);

    // 2. Teardown peer between getNextBuffer and releaseBuffer while buffer is actively held
    pair.patchTrack->clearPeerProxy();
    wp<TestPatchTrackBase> weakPatch = pair.patchTrack;
    pair.patchTrack.clear();

    // Invariant: patchTrack MUST remain pinned alive because recordTrack actively holds its buffer
    EXPECT_NE(weakPatch.promote(), nullptr)
            << "peer track should remain pinned alive while buffer is actively held";

    // 3. Calling releaseBuffer on recordTrack releases the buffer and unpins the peer
    pair.recordTrack->releaseBuffer(&buffer);
    assertBufferReset(buffer);

    // Invariant: patchTrack is cleanly deallocated only after releaseBuffer() unpins it
    EXPECT_EQ(weakPatch.promote(), nullptr)
            << "peer track should be deallocated after releaseBuffer unpins it";

    // 4. Subsequent getNextBuffer on recordTrack must safely return NO_INIT
    assertGetNextBufferReturnsNoInit(*pair.recordTrack);

    // 5. Calling clearPeerProxy on recordTrack must be safe and idempotent
    pair.recordTrack->clearPeerProxy();
    EXPECT_EQ(pair.recordTrack->getPeerTrack(), nullptr)
            << "getPeerTrack should return nullptr after clearPeerProxy";
}

TEST(AfThreadsTest, AmbisonicsIsValidPcmSinkChannelMask) {
    if (!com::android::media::audioserver::ambisonics_updownmix()) {
        GTEST_SKIP() << "ambisonics_updownmix flag disabled";
    }

    // 1. Valid ACN channel masks (channel count <= FCC_LIMIT (12))
    EXPECT_TRUE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_ACN_ORDER_1));  // 4 ch.
    EXPECT_TRUE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_ACN_ORDER_2));  // 9 ch.
    EXPECT_TRUE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_ACN_ORDER_5_HRZ));  // 11 ch.

    // 2. Channel count > FCC_LIMIT (12) (e.g. Order 3 = 16 channels) should return false
    EXPECT_FALSE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_ACN_ORDER_3));

    // 3. Invalid channel mask (e.g. AUDIO_CHANNEL_NONE)
    EXPECT_FALSE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_NONE));
}

struct DirectPlaybackAndRecordThreads {
    sp<FakeDeviceHal> fakeDeviceHal = sp<FakeDeviceHal>::make();
    std::unique_ptr<AudioHwDevice> hwDev = std::make_unique<AudioHwDevice>(
            1, "primary", fakeDeviceHal, static_cast<AudioHwDevice::Flags>(0));
    sp<FakeThreadCallback> callback = sp<FakeThreadCallback>::make();
    sp<FakeStreamOutHal> streamOutHal = sp<FakeStreamOutHal>::make();
    std::unique_ptr<FakeAudioStreamOut> output;
    sp<DirectOutputThread> playbackThread;
    sp<FakeStreamInHal> streamInHal = sp<FakeStreamInHal>::make();
    std::unique_ptr<FakeAudioStreamIn> input;
    sp<RecordThread> recordThread;

    DirectPlaybackAndRecordThreads() {
        output = std::make_unique<FakeAudioStreamOut>(hwDev.get(), AUDIO_OUTPUT_FLAG_DIRECT);
        output->stream = streamOutHal;
        playbackThread = sp<DirectOutputThread>::make(
                callback, output.get(), 1 /* id */, true /* systemReady */, audio_offload_info_t{});

        input = std::make_unique<FakeAudioStreamIn>(hwDev.get(), AUDIO_INPUT_FLAG_NONE);
        input->stream = streamInHal;
        recordThread = sp<RecordThread>::make(callback, IAfThreadBase::RECORD, input.get(),
                                              2 /* id */, true /* systemReady */);
    }

    ~DirectPlaybackAndRecordThreads() {
        if (playbackThread != nullptr) playbackThread->exit();
        if (recordThread != nullptr) recordThread->exit();
    }

    std::pair<sp<IAfPatchRecord>, sp<IAfPatchTrack>> createConnectedPatchPair(
            uint32_t sampleRate = 48000, size_t frameCount = 1024) {
        sp<IAfPatchRecord> patchRecord;
        {
            audio_utils::lock_guard _afLock(callback->mutex());
            audio_utils::lock_guard _thLock(recordThread->mutex());
            patchRecord = IAfPatchRecord::create(
                    recordThread.get(), sampleRate, AUDIO_CHANNEL_IN_STEREO,
                    AUDIO_FORMAT_PCM_16_BIT, frameCount, nullptr /* buffer */, 0 /* bufferSize */,
                    AUDIO_INPUT_FLAG_NONE, IAfPatchTrackBase::Timeout{} /* timeout */,
                    AUDIO_SOURCE_MIC);
        }

        sp<IAfPatchTrack> patchTrack;
        {
            audio_utils::lock_guard _afLock(callback->mutex());
            audio_utils::lock_guard _thLock(playbackThread->mutex());
            patchTrack = IAfPatchTrack::create(
                    playbackThread.get(), AUDIO_STREAM_PATCH, sampleRate, AUDIO_CHANNEL_OUT_STEREO,
                    AUDIO_FORMAT_PCM_16_BIT, frameCount,
                    patchRecord ? patchRecord->buffer() : nullptr,
                    patchRecord ? patchRecord->bufferSize() : 0, AUDIO_OUTPUT_FLAG_NONE,
                    0 /* portId */, IAfPatchTrackBase::Timeout{} /* timeout */,
                    1 /* frameCountToBeReady */, 1.0f /* speed */);
        }

        if (patchTrack != nullptr && patchRecord != nullptr) {
            patchTrack->setPeerProxy(patchRecord, true /* holdReference */);
            patchRecord->setPeerProxy(patchTrack, false /* holdReference */);
        }

        return {patchRecord, patchTrack};
    }
};

TEST(AfThreadsTest, PatchTrackAndPatchRecordDirectCoverage) {
    DirectPlaybackAndRecordThreads threads;
    auto [patchRecord, patchTrack] = threads.createConnectedPatchPair();
    ASSERT_NE(patchRecord, nullptr);
    ASSERT_EQ(NO_ERROR, patchRecord->initCheck());
    ASSERT_NE(patchTrack, nullptr);
    ASSERT_EQ(NO_ERROR, patchTrack->initCheck());

    // 1. Exercise PatchTrack::framesReady() in Tracks.cpp
    EXPECT_EQ(0u, patchTrack->framesReady());

    auto assertGetAndReleaseBuffer = [](auto& track, size_t requestedFrames = 64) {
        AudioBufferProvider::Buffer buf{};
        buf.frameCount = requestedFrames;
        status_t status = track->getNextBuffer(&buf);
        EXPECT_TRUE(status == NO_ERROR || status == WOULD_BLOCK || status == NOT_ENOUGH_DATA);
        track->releaseBuffer(&buf);
    };

    // 2. Exercise PatchTrack::getNextBuffer() and releaseBuffer() in Tracks.cpp
    assertGetAndReleaseBuffer(patchTrack);

    // Exercise PatchTrack with peer providing active buffer frames
    sp<FakePatchPeer> peerWithData = sp<FakePatchPeer>::make(0x55);
    peerWithData->mFrameCountToReturn = 64;
    patchTrack->setPeerProxy(peerWithData, false /* holdReference */);
    assertGetAndReleaseBuffer(patchTrack);

    // 3. Exercise PatchRecord::getNextBuffer() and releaseBuffer() in Tracks.cpp
    assertGetAndReleaseBuffer(patchRecord);

    // Exercise PatchRecord with empty peer buffer returning 0 frames
    sp<FakePatchPeer> peerEmpty = sp<FakePatchPeer>::make(0x00);
    peerEmpty->mFrameCountToReturn = 0;
    patchRecord->setPeerProxy(peerEmpty, false /* holdReference */);
    AudioBufferProvider::Buffer recordBuf{};
    recordBuf.frameCount = 64;
    EXPECT_EQ(WOULD_BLOCK, patchRecord->getNextBuffer(&recordBuf));
    EXPECT_EQ(0u, recordBuf.frameCount);
    patchRecord->releaseBuffer(&recordBuf);

    // 4. Exercise framesReady() on-demand peer and fallback when peer is cleared
    sp<FakePatchPeer> peerOnDemand = sp<FakePatchPeer>::make(0x33);
    peerOnDemand->mProducesBufferOnDemand = true;
    patchTrack->setPeerProxy(peerOnDemand, false /* holdReference */);
    EXPECT_EQ(std::numeric_limits<size_t>::max(), patchTrack->framesReady());

    patchTrack->clearPeerProxy();
    EXPECT_EQ(64u, patchTrack->framesReady());

    // 5. Exercise getNextBuffer() returning NO_INIT when peer is cleared in Tracks.cpp
    assertGetNextBufferReturnsNoInit(patchTrack, 64);
    patchRecord->clearPeerProxy();
    assertGetNextBufferReturnsNoInit(patchRecord, 64);
}

TEST(AfThreadsTest, PatchPanelSoftwareBridgeCreateAndClearConnections) {
    DirectPlaybackAndRecordThreads threads;
    auto panel = sp<FakePatchPanel>::make();
    ASSERT_NE(panel, nullptr);

    struct audio_patch swAudioPatch{};
    swAudioPatch.num_sources = 1;
    swAudioPatch.sources[0].type = AUDIO_PORT_TYPE_DEVICE;
    swAudioPatch.sources[0].id = 1;
    swAudioPatch.num_sinks = 1;
    swAudioPatch.sinks[0].type = AUDIO_PORT_TYPE_DEVICE;
    swAudioPatch.sinks[0].id = 2;

    IAfPatchPanel::Patch swPatch(swAudioPatch, false /*endpointPatch*/);
    swPatch.mPlayback.setThread(threads.playbackThread, false /*closeThread*/);
    swPatch.mRecord.setThread(threads.recordThread, false /*closeThread*/);

    {
        audio_utils::lock_guard _afLock(threads.callback->mutex());
        status_t status = swPatch.createConnections_l(panel);
        EXPECT_EQ(NO_ERROR, status) << "createConnections_l should succeed";
        EXPECT_TRUE(swPatch.isSoftware()) << "patch should be software patch";
        EXPECT_NE(nullptr, swPatch.mRecord.track()) << "record track should be created";
        EXPECT_NE(nullptr, swPatch.mPlayback.track()) << "playback track should be created";

        // Exercise getLatencyMs() on active software patch
        double latencyMs = 0.0;
        EXPECT_EQ(INVALID_OPERATION, swPatch.getLatencyMs(&latencyMs));

        // Clear connections, which must safely stop tracks and close connections
        swPatch.clearConnections_l(panel);
        EXPECT_FALSE(swPatch.isSoftware()) << "handles should be cleared";
        EXPECT_EQ(nullptr, swPatch.mRecord.track()) << "record track should be null";
        EXPECT_EQ(nullptr, swPatch.mPlayback.track()) << "playback track should be null";
    }
}

} // namespace android
