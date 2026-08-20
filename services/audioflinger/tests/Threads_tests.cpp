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
#include <com_android_media_audioserver.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <media/AidlConversionCppNdk.h>
#include <media/IPermissionProvider.h>
#include <system/audio.h>
// go/keep-sorted end

#include <datapath/AudioHwDevice.h>
#include <media/audiohal/EffectsFactoryHalInterface.h>
#include "IAfEffect.h"
#include "IAfPatchPanel.h"
#include "IAfThread.h"
#include "MelReporter.h"
#include "Threads.h"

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
    mutable audio_utils::mutex mMutex;
    std::shared_ptr<audio_utils::TimerQueue> mTimerQueue =
            std::make_shared<audio_utils::TimerQueue>();
    FakePermissionProvider mPermissionProvider;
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
    status_t write(const void*, size_t, size_t *written) override {
        if (written) *written = 0;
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
    status_t read(void*, size_t, size_t *read) override {
        if (read) *read = 0;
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

} // namespace android
