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

#define LOG_TAG "AfPatchPanel_tests"

#include <gtest/gtest.h>
#include <media/PatchBuilder.h>
#include <system/audio.h>

#include "IAfPatchPanel.h"
#include "PatchCommandThread.h"
#include "PatchPanel.h"

namespace android {

class FakeAfPatchPanelCallback : public IAfPatchPanelCallback {
public:
    // Explicitly initialize with kAudioFlinger_Mutex rank so acquiring PatchCommandThread_Mutex
    // while holding this callback mutex adheres to the audio_utils lock hierarchy and avoids
    // mutex ranking assertion failures during test execution.
    mutable audio_utils::mutex mMutex{audio_utils::MutexOrder::kAudioFlinger_Mutex};
    audio_unique_id_t mNextId = 1000;
    std::map<audio_module_handle_t, AudioHwDevice*> mHwDevices;
    sp<PatchCommandThread> mPatchCommandThread = sp<PatchCommandThread>::make();

    audio_utils::mutex& mutex() const override RETURN_CAPABILITY(audio_utils::AudioFlinger_Mutex) {
        return mMutex;
    }

    audio_unique_id_t nextUniqueId(audio_unique_id_use_t /*use*/) override {
        return ++mNextId;
    }

    void closeThreadInternal_l(const sp<IAfPlaybackThread>& /*thread*/) override {}
    void closeThreadInternal_l(const sp<IAfRecordThread>& /*thread*/) override {}

    IAfPlaybackThread* primaryPlaybackThread_l() const override { return nullptr; }
    IAfPlaybackThread* checkPlaybackThread_l(audio_io_handle_t /*output*/) const override {
        return nullptr;
    }
    IAfRecordThread* checkRecordThread_l(audio_io_handle_t /*input*/) const override {
        return nullptr;
    }
    IAfMmapThread* checkMmapThread_l(audio_io_handle_t /*io*/) const override {
        return nullptr;
    }

    sp<IAfThreadBase> openInput_l(
            audio_module_handle_t /*module*/,
            audio_io_handle_t* /*input*/,
            audio_config_t* /*config*/,
            audio_devices_t /*device*/,
            const char* /*address*/,
            audio_source_t /*source*/,
            audio_input_flags_t /*flags*/,
            audio_devices_t /*outputDevice*/,
            const String8& /*outputDeviceAddress*/,
            int32_t /*mixPortHalId*/) override {
        return nullptr;
    }

    sp<IAfThreadBase> openOutput_l(
            audio_module_handle_t /*module*/,
            audio_io_handle_t* /*output*/,
            audio_config_t* /*halConfig*/,
            audio_config_base_t* /*mixerConfig*/,
            audio_devices_t /*deviceType*/,
            const String8& /*address*/,
            audio_output_flags_t* /*flags*/,
            audio_attributes_t /*attributes*/,
            int32_t /*mixPortHalId*/) override {
        return nullptr;
    }

    const std::map<audio_module_handle_t, AudioHwDevice*>& getAudioHwDevs_l() const override {
        return mHwDevices;
    }

    const sp<PatchCommandThread>& getPatchCommandThread() override {
        return mPatchCommandThread;
    }

    void updateDownStreamPatches_l(
            const struct audio_patch* /*patch*/,
            const std::set<audio_io_handle_t>& /*streams*/) override {}

    void updateOutDevicesForRecordThreads_l(
            const DeviceDescriptorBaseVector& /*devices*/) override {}

    IAfRecordThread* getRecordThreadForDevice_l(
            audio_devices_t /*deviceType*/,
            const String8& /*address*/) const override {
        return nullptr;
    }
};

class TestPatchPanel : public PatchPanel {
public:
    using PatchPanel::PatchPanel;
    using PatchPanel::erasePatch_l;

    void addPatch_l(audio_patch_handle_t handle, Patch&& patch)
            REQUIRES(audio_utils::AudioFlinger_Mutex) {
        mPatches.emplace(handle, std::move(patch));
    }
};

// --- Test Cases ---

TEST(AfPatchPanelTest, PatchLifecycleSoftwareStatus) {
    struct audio_patch audioPatch{};
    audioPatch.num_sources = 1;
    audioPatch.sources[0].type = AUDIO_PORT_TYPE_DEVICE;
    audioPatch.num_sinks = 1;
    audioPatch.sinks[0].type = AUDIO_PORT_TYPE_DEVICE;

    IAfPatchPanel::Patch patch(audioPatch, false /*endpointPatch*/);
    EXPECT_FALSE(patch.isSoftware());

    // Setting either playback or record handle makes isSoftware() true
    *patch.mPlayback.handlePtr() = 123;
    EXPECT_TRUE(patch.isSoftware());

    *patch.mPlayback.handlePtr() = AUDIO_PATCH_HANDLE_NONE;
    EXPECT_FALSE(patch.isSoftware());

    *patch.mRecord.handlePtr() = 456;
    EXPECT_TRUE(patch.isSoftware());

    *patch.mRecord.handlePtr() = AUDIO_PATCH_HANDLE_NONE;
    EXPECT_FALSE(patch.isSoftware());
}

TEST(AfPatchPanelTest, PatchMoveAndSwap) {
    struct audio_patch audioPatch{};
    audioPatch.num_sources = 1;
    audioPatch.sources[0].type = AUDIO_PORT_TYPE_DEVICE;
    audioPatch.sources[0].id = 42;
    audioPatch.num_sinks = 1;
    audioPatch.sinks[0].type = AUDIO_PORT_TYPE_MIX;
    audioPatch.sinks[0].id = 84;

    IAfPatchPanel::Patch patch1(audioPatch, true /*endpointPatch*/);
    patch1.mHalHandle = 777;
    *patch1.mPlayback.handlePtr() = 100;

    // Move constructor
    IAfPatchPanel::Patch patch2(std::move(patch1));
    EXPECT_EQ(patch2.mHalHandle, 777);
    EXPECT_EQ(patch2.mPlayback.handle(), 100);
    EXPECT_TRUE(patch2.mIsEndpointPatch);
    EXPECT_TRUE(patch2.isSoftware());

    // Swap
    IAfPatchPanel::Patch patch3;
    swap(patch2, patch3);
    EXPECT_EQ(patch3.mHalHandle, 777);
    EXPECT_EQ(patch3.mPlayback.handle(), 100);
    EXPECT_EQ(patch2.mHalHandle, AUDIO_PATCH_HANDLE_NONE);
    EXPECT_EQ(patch2.mPlayback.handle(), AUDIO_PATCH_HANDLE_NONE);

    // Move assignment
    IAfPatchPanel::Patch patch4;
    patch4 = std::move(patch3);
    EXPECT_EQ(patch4.mHalHandle, 777);
    EXPECT_EQ(patch4.mPlayback.handle(), 100);

    // Clean up handles so ~Endpoint does not log error
    *patch4.mPlayback.handlePtr() = AUDIO_PATCH_HANDLE_NONE;
}

TEST(AfPatchPanelTest, EndpointCheckTrackNullReturnsNoMemory) {
    IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> playbackEndpoint;
    EXPECT_EQ(playbackEndpoint.checkTrack(nullptr), NO_MEMORY);
    EXPECT_EQ(playbackEndpoint.handle(), AUDIO_PATCH_HANDLE_NONE);
    EXPECT_EQ(playbackEndpoint.track(), nullptr);
    EXPECT_EQ(playbackEndpoint.thread(), nullptr);

    IAfPatchPanel::Endpoint<IAfRecordThread, IAfPatchRecord> recordEndpoint;
    EXPECT_EQ(recordEndpoint.checkTrack(nullptr), NO_MEMORY);
    EXPECT_EQ(recordEndpoint.handle(), AUDIO_PATCH_HANDLE_NONE);
    EXPECT_EQ(recordEndpoint.track(), nullptr);
    EXPECT_EQ(recordEndpoint.thread(), nullptr);
}

TEST(AfPatchPanelTest, EndpointMoveAndSwap) {
    IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> ep1;
    *ep1.handlePtr() = 123;

    // Test move constructor
    IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> ep2(std::move(ep1));
    EXPECT_EQ(ep2.handle(), 123);
    EXPECT_EQ(ep2.track(), nullptr);
    EXPECT_EQ(ep2.thread(), nullptr);

    // Self move assignment
    auto& ref = ep2;
    ep2 = std::move(ref);
    EXPECT_EQ(ep2.handle(), 123);

    // Test move assignment
    IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> ep3;
    ep3 = std::move(ep2);
    EXPECT_EQ(ep3.handle(), 123);

    // Clean up handles so ~Endpoint does not log error
    *ep3.handlePtr() = AUDIO_PATCH_HANDLE_NONE;
}

TEST(AfPatchPanelTest, EndpointCloseConnectionsNullThread) {
    auto callback = sp<FakeAfPatchPanelCallback>::make();
    auto panel = IAfPatchPanel::create(callback);
    ASSERT_NE(panel, nullptr);

    IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> ep;
    {
        audio_utils::lock_guard _l(callback->mutex());
        ep.closeConnections_l(panel);
    }
    EXPECT_EQ(ep.handle(), AUDIO_PATCH_HANDLE_NONE);
    EXPECT_EQ(ep.track(), nullptr);
    EXPECT_EQ(ep.thread(), nullptr);
}

TEST(AfPatchPanelTest, CreatePatchPanelInvalidParameters) {
    auto callback = sp<FakeAfPatchPanelCallback>::make();
    auto panel = IAfPatchPanel::create(callback);
    ASSERT_NE(panel, nullptr);

    audio_patch_handle_t handle = AUDIO_PATCH_HANDLE_NONE;

    // nullptr patch or handle returns BAD_VALUE
    {
        audio_utils::lock_guard _l(callback->mutex());
        EXPECT_EQ(panel->createAudioPatch_l(nullptr, &handle), BAD_VALUE);
        struct audio_patch patch{};
        EXPECT_EQ(panel->createAudioPatch_l(&patch, nullptr), BAD_VALUE);
    }

    // Invalid patch with > 2 sources returns INVALID_OPERATION
    {
        struct audio_patch patch{};
        patch.num_sources = 3;
        patch.num_sinks = 1;
        audio_utils::lock_guard _l(callback->mutex());
        EXPECT_EQ(panel->createAudioPatch_l(&patch, &handle), INVALID_OPERATION);
    }

    // Releasing invalid handle returns BAD_VALUE
    {
        audio_utils::lock_guard _l(callback->mutex());
        EXPECT_EQ(panel->releaseAudioPatch_l(9999), BAD_VALUE);
    }
}

TEST(AfPatchPanelTest, EndpointCloseConnectionsThreadLifecycle) {
    auto callback = sp<FakeAfPatchPanelCallback>::make();
    auto panel = IAfPatchPanel::create(callback);
    ASSERT_NE(panel, nullptr);

    // Case 1: mCloseThread = true (default)
    {
        IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> ep;
        ep.setThread(nullptr, true /*closeThread*/);
        {
            audio_utils::lock_guard _l(callback->mutex());
            ep.closeConnections_l(panel);
        }
        EXPECT_EQ(ep.thread(), nullptr);
        EXPECT_EQ(ep.track(), nullptr);
    }

    // Case 2: mCloseThread = false
    {
        IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> ep;
        ep.setThread(nullptr, false /*closeThread*/);
        {
            audio_utils::lock_guard _l(callback->mutex());
            ep.closeConnections_l(panel);
        }
        EXPECT_EQ(ep.thread(), nullptr);
        EXPECT_EQ(ep.track(), nullptr);
    }
}

TEST(AfPatchPanelTest, PatchClearConnectionsResetsSoftwareStatus) {
    auto callback = sp<FakeAfPatchPanelCallback>::make();
    auto panel = IAfPatchPanel::create(callback);
    ASSERT_NE(panel, nullptr);

    struct audio_patch audioPatch{};
    audioPatch.num_sources = 1;
    audioPatch.sources[0].type = AUDIO_PORT_TYPE_DEVICE;
    audioPatch.num_sinks = 1;
    audioPatch.sinks[0].type = AUDIO_PORT_TYPE_DEVICE;

    IAfPatchPanel::Patch patch(audioPatch, false /*endpointPatch*/);
    *patch.mPlayback.handlePtr() = AUDIO_PATCH_HANDLE_NONE;
    *patch.mRecord.handlePtr() = AUDIO_PATCH_HANDLE_NONE;
    EXPECT_FALSE(patch.isSoftware());

    // Simulate software patch endpoint creation
    *patch.mPlayback.handlePtr() = 101;
    *patch.mRecord.handlePtr() = 102;
    EXPECT_TRUE(patch.isSoftware());

    {
        audio_utils::lock_guard _l(callback->mutex());
        // Clean up connections
        patch.clearConnections_l(panel);
    }

    // Verify handles are reset to NONE so ~Patch() and ~Endpoint() destruct cleanly
    EXPECT_EQ(patch.mPlayback.handle(), AUDIO_PATCH_HANDLE_NONE);
    EXPECT_EQ(patch.mRecord.handle(), AUDIO_PATCH_HANDLE_NONE);
    EXPECT_FALSE(patch.isSoftware());
    EXPECT_EQ(patch.mPlayback.thread(), nullptr);
    EXPECT_EQ(patch.mPlayback.track(), nullptr);
    EXPECT_EQ(patch.mRecord.thread(), nullptr);
    EXPECT_EQ(patch.mRecord.track(), nullptr);
}

TEST(AfPatchPanelTest, EndpointPeerProxyFlagMoveAndClear) {
    IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> ep1;
    // Calling clearTrackPeer with nullptr track should be a safe no-op
    ep1.clearTrackPeer();

    IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> ep2(std::move(ep1));
    ep2.clearTrackPeer();
    EXPECT_EQ(ep2.track(), nullptr);

    IAfPatchPanel::Endpoint<IAfPlaybackThread, IAfPatchTrack> ep3;
    ep3 = std::move(ep2);
    ep3.clearTrackPeer();
    EXPECT_EQ(ep3.track(), nullptr);
}

TEST(AfPatchPanelTest, PatchGetLatencyInvalidWhenNotSoftwareOrTracksNull) {
    struct audio_patch audioPatch{};
    audioPatch.num_sources = 1;
    audioPatch.sources[0].type = AUDIO_PORT_TYPE_DEVICE;
    audioPatch.num_sinks = 1;
    audioPatch.sinks[0].type = AUDIO_PORT_TYPE_DEVICE;

    IAfPatchPanel::Patch patch(audioPatch, false /*endpointPatch*/);
    double latencyMs = 0.0;

    // Branch 1: !isSoftware()
    EXPECT_FALSE(patch.isSoftware());
    EXPECT_EQ(patch.getLatencyMs(&latencyMs), INVALID_OPERATION);

    // Branch 2: isSoftware() is true, but mRecord.track() == nullptr
    *patch.mRecord.handlePtr() = 123;
    EXPECT_TRUE(patch.isSoftware());
    EXPECT_EQ(patch.mRecord.track(), nullptr);
    EXPECT_EQ(patch.getLatencyMs(&latencyMs), INVALID_OPERATION);

    // Clean up handle so ~Endpoint does not log leak error
    *patch.mRecord.handlePtr() = AUDIO_PATCH_HANDLE_NONE;
}

TEST(AfPatchPanelTest, CreatePatchPanelSourceSinkCountValidation) {
    auto callback = sp<FakeAfPatchPanelCallback>::make();
    auto panel = IAfPatchPanel::create(callback);
    ASSERT_NE(panel, nullptr);

    audio_patch_handle_t handle = AUDIO_PATCH_HANDLE_NONE;

    // 0 sources -> BAD_VALUE
    {
        struct audio_patch patch{};
        patch.num_sources = 0;
        patch.num_sinks = 1;
        patch.sinks[0].type = AUDIO_PORT_TYPE_DEVICE;
        audio_utils::lock_guard _l(callback->mutex());
        EXPECT_EQ(panel->createAudioPatch_l(&patch, &handle), BAD_VALUE);
    }

    // 1 source and 0 sinks -> BAD_VALUE
    {
        struct audio_patch patch{};
        patch.num_sources = 1;
        patch.sources[0].type = AUDIO_PORT_TYPE_DEVICE;
        patch.num_sinks = 0;
        audio_utils::lock_guard _l(callback->mutex());
        EXPECT_EQ(panel->createAudioPatch_l(&patch, &handle), BAD_VALUE);
    }
}

TEST(AfPatchPanelTest, ReleaseAudioPatchHandlesValidation) {
    auto callback = sp<FakeAfPatchPanelCallback>::make();
    auto panel = IAfPatchPanel::create(callback);
    ASSERT_NE(panel, nullptr);

    audio_utils::lock_guard _l(callback->mutex());
    // AUDIO_PATCH_HANDLE_NONE is not in mPatches
    EXPECT_EQ(panel->releaseAudioPatch_l(AUDIO_PATCH_HANDLE_NONE), BAD_VALUE);
    // Arbitrary unknown handle
    EXPECT_EQ(panel->releaseAudioPatch_l(12345), BAD_VALUE);
}

TEST(AfPatchPanelTest, EraseSoftwarePatchClearsConnectionsAndReleasesEndpoints) {
    auto callback = sp<FakeAfPatchPanelCallback>::make();
    auto panel = sp<TestPatchPanel>::make(callback);
    ASSERT_NE(panel, nullptr);

    constexpr audio_patch_handle_t kSwPatchHandle = 100;
    constexpr audio_patch_handle_t kRecordEndpointHandle = 101;
    constexpr audio_patch_handle_t kPlaybackEndpointHandle = 102;

    struct audio_patch recordAudioPatch{};
    recordAudioPatch.num_sources = 1;
    recordAudioPatch.sources[0].type = AUDIO_PORT_TYPE_DEVICE;
    recordAudioPatch.num_sinks = 1;
    recordAudioPatch.sinks[0].type = AUDIO_PORT_TYPE_MIX;
    IAfPatchPanel::Patch recordPatch(recordAudioPatch, true /*endpointPatch*/);
    recordPatch.mHalHandle = 201;
    *recordPatch.mRecord.handlePtr() = kRecordEndpointHandle;

    struct audio_patch playbackAudioPatch{};
    playbackAudioPatch.num_sources = 1;
    playbackAudioPatch.sources[0].type = AUDIO_PORT_TYPE_MIX;
    playbackAudioPatch.num_sinks = 1;
    playbackAudioPatch.sinks[0].type = AUDIO_PORT_TYPE_DEVICE;
    IAfPatchPanel::Patch playbackPatch(playbackAudioPatch, true /*endpointPatch*/);
    playbackPatch.mHalHandle = 202;
    *playbackPatch.mPlayback.handlePtr() = kPlaybackEndpointHandle;

    struct audio_patch swAudioPatch{};
    swAudioPatch.num_sources = 1;
    swAudioPatch.sources[0].type = AUDIO_PORT_TYPE_DEVICE;
    swAudioPatch.num_sinks = 1;
    swAudioPatch.sinks[0].type = AUDIO_PORT_TYPE_DEVICE;
    IAfPatchPanel::Patch swPatch(swAudioPatch, false /*endpointPatch*/);
    *swPatch.mRecord.handlePtr() = kRecordEndpointHandle;
    *swPatch.mPlayback.handlePtr() = kPlaybackEndpointHandle;
    EXPECT_TRUE(swPatch.isSoftware());

    {
        audio_utils::lock_guard _l(callback->mutex());
        panel->addPatch_l(kRecordEndpointHandle, std::move(recordPatch));
        panel->addPatch_l(kPlaybackEndpointHandle, std::move(playbackPatch));
        panel->addPatch_l(kSwPatchHandle, std::move(swPatch));
        EXPECT_EQ(panel->patches_l().size(), 3u);

        // Erasing the software bridge patch must invoke clearConnections_l on it,
        // which releases the associated record and playback endpoint patches from mPatches.
        panel->erasePatch_l(kSwPatchHandle);
        EXPECT_TRUE(panel->patches_l().empty());
    }
}

} // namespace android
