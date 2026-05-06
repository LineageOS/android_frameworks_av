/*
 * Copyright 2015 The Android Open Source Project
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

//#define LOG_NDEBUG 0
#define LOG_TAG "ResourceManagerService_test"

#include <random>
#include <sstream>
#include <thread>
#include <chrono>
#include <android_media_codec.h>

#include <utils/Log.h>

#include <atomic>
#include <android/binder_libbinder.h>
#include <binder/Binder.h>
#include <aidl/android/hardware/media/c2/BnComponent.h>
#include <aidl/android/hardware/media/c2/IComponentInterface.h>
#include <aidl/android/hardware/media/c2/IInputSink.h>
#include <aidl/android/hardware/media/c2/IInputSurface.h>
#include <aidl/android/hardware/media/c2/IInputSurfaceConnection.h>

#include "ResourceManagerServiceTestUtils.h"
#include "ResourceTracker.h"
#include "ResourceManagerService.h"

namespace android {
using ::aidl::android::hardware::media::c2::BnComponent;
using ::aidl::android::hardware::media::c2::IComponentInterface;
using ::aidl::android::hardware::media::c2::IInputSurface;
using ::aidl::android::hardware::media::c2::IInputSurfaceConnection;
using ::aidl::android::hardware::media::c2::IInputSink;
using ::aidl::android::hardware::media::c2::WorkBundle;

namespace common = ::aidl::android::hardware::common;

struct MockComponent : public BnComponent {
    // Methods from IComponent follow.
    ::ndk::ScopedAStatus queue(const WorkBundle& workBundle) override {
        (void)workBundle;
        return Status::ok();
    }

    ::ndk::ScopedAStatus flush(WorkBundle *workBundle) override {
        (void)workBundle;
        return Status::ok();
    }

    ::ndk::ScopedAStatus drain(bool withEos) override {
        (void)withEos;
        return Status::ok();
    }

    ::ndk::ScopedAStatus createBlockPool(
            const IComponent::BlockPoolAllocator &allocator,
            IComponent::BlockPool *blockPool) override {
        (void)allocator;
        (void)blockPool;
        return Status::ok();
    }

    ::ndk::ScopedAStatus destroyBlockPool(int64_t blockPoolId) override {
        (void)blockPoolId;
        return Status::ok();
    }

    ::ndk::ScopedAStatus start() override {
        return Status::ok();
    }

    ::ndk::ScopedAStatus stop() override {
        return Status::ok();
    }

    ::ndk::ScopedAStatus reset() override {
        return Status::ok();
    }

    ::ndk::ScopedAStatus release() override {
        mReleased = true;
        return Status::ok();
    }

    ::ndk::ScopedAStatus getInterface(
            std::shared_ptr<IComponentInterface> *intf) override {
        (void)intf;
        return Status::ok();
    }

    ::ndk::ScopedAStatus configureVideoTunnel(
            int32_t avSyncHwId,
            common::NativeHandle* handle) override {
        (void)avSyncHwId;
        (void)handle;
        return Status::ok();
    }

    ::ndk::ScopedAStatus connectToInputSurface(
            const std::shared_ptr<IInputSurface>& inputSurface,
            std::shared_ptr<IInputSurfaceConnection> *connection) override {
        (void)inputSurface;
        (void)connection;
        return Status::ok();
    }

    ::ndk::ScopedAStatus asInputSink(
            std::shared_ptr<IInputSink> *sink) override {
        (void)sink;
        return Status::ok();
    }

    bool isReleased() const { return mReleased.load(); }

private:
    std::atomic<bool> mReleased = false;
};


class ResourceManagerServiceTest : public ResourceManagerServiceTestBase {
private:
    // Limit the loop to maximum of 20 attempts.
    const int kMaxAttempts = 20;

private:
    static MediaResource createSecureVideoCodecResource(int amount = 1) {
        return MediaResource(MediaResource::Type::kSecureCodec,
            MediaResource::SubType::kHwVideoCodec, amount);
    }

    static MediaResource createNonSecureVideoCodecResource(int amount = 1) {
        return MediaResource(MediaResource::Type::kNonSecureCodec,
            MediaResource::SubType::kHwVideoCodec, amount);
    }

    static MediaResource createSecureAudioCodecResource(int amount = 1) {
        return MediaResource(MediaResource::Type::kSecureCodec,
            MediaResource::SubType::kHwAudioCodec, amount);
    }

    static MediaResource createNonSecureAudioCodecResource(int amount = 1) {
        return MediaResource(MediaResource::Type::kNonSecureCodec,
            MediaResource::SubType::kHwAudioCodec, amount);
    }

    static MediaResource createSecureImageCodecResource(int amount = 1) {
        return MediaResource(MediaResource::Type::kSecureCodec,
            MediaResource::SubType::kHwImageCodec, amount);
    }

    static MediaResource createNonSecureImageCodecResource(int amount = 1) {
        return MediaResource(MediaResource::Type::kNonSecureCodec,
            MediaResource::SubType::kHwImageCodec, amount);
    }

    static MediaResource createGraphicMemoryResource(int amount = 1) {
        return MediaResource(MediaResource::Type::kGraphicMemory,
            MediaResource::SubType::kUnspecifiedSubType, amount);
    }

    static MediaResource createDrmSessionResource(int amount = 1) {
        return MediaResource(MediaResource::Type::kDrmSession,
            MediaResource::SubType::kUnspecifiedSubType, amount);
    }

    static MediaResource createBatteryResource() {
        return MediaResource(MediaResource::Type::kBattery,
            MediaResource::SubType::kUnspecifiedSubType, 1);
    }

    static MediaResource createCpuBoostResource() {
        return MediaResource(MediaResource::Type::kCpuBoost,
            MediaResource::SubType::kUnspecifiedSubType, 1);
    }

    static const int32_t sHwResourceType =
            static_cast<int32_t>(MediaResourceType::kHwResourceTypeMin);

public:
    ResourceManagerServiceTest(bool newRM = false) : ResourceManagerServiceTestBase(newRM) {}

    void updateConfig(bool bSupportsMultipleSecureCodecs, bool bSupportsSecureWithNonSecureCodec) {
        std::vector<MediaResourcePolicyParcel> policies;
        policies.push_back(
                MediaResourcePolicy(
                        IResourceManagerService::kPolicySupportsMultipleSecureCodecs,
                        bSupportsMultipleSecureCodecs ? "true" : "false"));
        policies.push_back(
                MediaResourcePolicy(
                        IResourceManagerService::kPolicySupportsSecureWithNonSecureCodec,
                        bSupportsSecureWithNonSecureCodec ? "true" : "false"));
        mService->config(policies);
    }

    // test set up
    // ---------------------------------------------------------------------------------
    //   pid                priority         client           type               number
    // ---------------------------------------------------------------------------------
    //   kTestPid1(30)      30               mTestClient1     secure codec       1
    //                                                        graphic memory     200
    //                                                        graphic memory     200
    // ---------------------------------------------------------------------------------
    //   kTestPid2(20)      20               mTestClient2     non-secure codec   1
    //                                                        graphic memory     300
    //                                       -------------------------------------------
    //                                       mTestClient3     secure codec       1
    //                                                        graphic memory     100
    // ---------------------------------------------------------------------------------
    void addResource() {
        // kTestPid1 mTestClient1
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);
        resources1.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 200));
        std::vector<MediaResourceParcel> resources11;
        resources11.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 200));
        mService->addResource(client1Info, mTestClient1, resources11);

        // kTestPid2 mTestClient2
        std::vector<MediaResourceParcel> resources2;
        resources2.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, 1));
        resources2.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 300));
        ClientInfoParcel client2Info{.pid = static_cast<int32_t>(kTestPid2),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(mTestClient2),
                                     .name = "none"};
        mService->addResource(client2Info, mTestClient2, resources2);

        // kTestPid2 mTestClient3
        std::vector<MediaResourceParcel> resources3;
        ClientInfoParcel client3Info{.pid = static_cast<int32_t>(kTestPid2),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(mTestClient3),
                                     .name = "none"};
        mService->addResource(client3Info, mTestClient3, resources3);
        resources3.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        resources3.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 100));
        mService->addResource(client3Info, mTestClient3, resources3);

        const PidResourceInfosMap &map = mService->getResourceMap();
        EXPECT_EQ(2u, map.size());
        const auto& mapIndex1 = map.find(kTestPid1);
        EXPECT_TRUE(mapIndex1 != map.end());
        const ResourceInfos &infos1 = mapIndex1->second;
        EXPECT_EQ(1u, infos1.size());
        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, resources1);

        const auto& mapIndex2 = map.find(kTestPid2);
        EXPECT_TRUE(mapIndex2 != map.end());
        const ResourceInfos &infos2 = mapIndex2->second;
        EXPECT_EQ(2u, infos2.size());
        expectEqResourceInfo(infos2.at(getId(mTestClient2)), kTestUid2, mTestClient2, resources2);
        expectEqResourceInfo(infos2.at(getId(mTestClient3)), kTestUid2, mTestClient3, resources3);
    }

    void testCombineResourceWithNegativeValues() {
        // kTestPid1 mTestClient1
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kDrmSession, -100));
        resources1.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, -100));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);

        // Expected result:
        // 1) the client should have been added;
        // 2) both resource entries should have been rejected, resource list should be empty.
        const PidResourceInfosMap &map = mService->getResourceMap();
        EXPECT_EQ(1u, map.size());
        const auto& mapIndex1 = map.find(kTestPid1);
        EXPECT_TRUE(mapIndex1 != map.end());
        const ResourceInfos &infos1 = mapIndex1->second;
        EXPECT_EQ(1u, infos1.size());
        std::vector<MediaResourceParcel> expected;
        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, expected);

        resources1.clear();
        resources1.push_back(MediaResource(MediaResource::Type::kDrmSession, INT64_MAX));
        resources1.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, INT64_MAX));
        mService->addResource(client1Info, mTestClient1, resources1);
        resources1.clear();
        resources1.push_back(MediaResource(MediaResource::Type::kDrmSession, 10));
        resources1.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, 10));
        mService->addResource(client1Info, mTestClient1, resources1);

        // Expected result:
        // Both values should saturate to INT64_MAX
        expected.push_back(MediaResource(MediaResource::Type::kDrmSession, INT64_MAX));
        expected.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, INT64_MAX));
        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, expected);

        resources1.clear();
        resources1.push_back(MediaResource(MediaResource::Type::kDrmSession, -10));
        resources1.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, -10));
        mService->addResource(client1Info, mTestClient1, resources1);

        // Expected result:
        // 1) DrmSession resource should allow negative value addition, and value should drop accordingly
        // 2) Non-drm session resource should ignore negative value addition.
        expected.push_back(MediaResource(MediaResource::Type::kDrmSession, INT64_MAX - 10));
        expected.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, INT64_MAX));
        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, expected);

        resources1.clear();
        resources1.push_back(MediaResource(MediaResource::Type::kDrmSession, INT64_MIN));
        mService->addResource(client1Info, mTestClient1, resources1);

        // Expected result:
        // 1) DrmSession resource value should drop to 0, but the entry shouldn't be removed.
        // 2) Non-drm session resource should ignore negative value addition.
        expected.clear();
        expected.push_back(MediaResource(MediaResource::Type::kDrmSession, 0));
        expected.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, INT64_MAX));
        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, expected);
    }

    void testConfig() {
        EXPECT_TRUE(mService->mSupportsMultipleSecureCodecs);
        EXPECT_TRUE(mService->mSupportsSecureWithNonSecureCodec);

        updateConfig(true, false);
        EXPECT_TRUE(mService->mSupportsMultipleSecureCodecs);
        EXPECT_FALSE(mService->mSupportsSecureWithNonSecureCodec);

        updateConfig(false, true);
        EXPECT_FALSE(mService->mSupportsMultipleSecureCodecs);
        EXPECT_TRUE(mService->mSupportsSecureWithNonSecureCodec);
    }

    void testCombineResource() {
        // kTestPid1 mTestClient1
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);

        std::vector<MediaResourceParcel> resources11;
        resources11.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 200));
        mService->addResource(client1Info, mTestClient1, resources11);

        const PidResourceInfosMap &map = mService->getResourceMap();
        EXPECT_EQ(1u, map.size());
        const auto& mapIndex1 = map.find(kTestPid1);
        EXPECT_TRUE(mapIndex1 != map.end());
        const ResourceInfos &infos1 = mapIndex1->second;
        EXPECT_EQ(1u, infos1.size());

        // test adding existing types to combine values
        resources1.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 100));
        mService->addResource(client1Info, mTestClient1, resources1);

        std::vector<MediaResourceParcel> expected;
        expected.push_back(MediaResource(MediaResource::Type::kSecureCodec, 2));
        expected.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 300));
        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, expected);

        // test adding new types (including types that differs only in subType)
        resources11.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, 1));
        resources11.push_back(MediaResource(MediaResource::Type::kSecureCodec,
                                            MediaResource::SubType::kHwVideoCodec, 1));
        mService->addResource(client1Info, mTestClient1, resources11);

        expected.clear();
        expected.push_back(MediaResource(MediaResource::Type::kSecureCodec, 2));
        expected.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, 1));
        expected.push_back(MediaResource(MediaResource::Type::kSecureCodec,
                                         MediaResource::SubType::kHwVideoCodec, 1));
        expected.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 500));
        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, expected);
    }

    void testRemoveResource() {
        // kTestPid1 mTestClient1
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);

        std::vector<MediaResourceParcel> resources11;
        resources11.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 200));
        mService->addResource(client1Info, mTestClient1, resources11);

        const PidResourceInfosMap &map = mService->getResourceMap();
        EXPECT_EQ(1u, map.size());
        const auto& mapIndex1 = map.find(kTestPid1);
        EXPECT_TRUE(mapIndex1 != map.end());
        const ResourceInfos &infos1 = mapIndex1->second;
        EXPECT_EQ(1u, infos1.size());

        // test partial removal
        resources11[0].value = 100;
        mService->removeResource(client1Info, resources11);

        std::vector<MediaResourceParcel> expected;
        expected.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        expected.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 100));
        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, expected);

        // test removal request with negative value, should be ignored
        resources11[0].value = -10000;
        mService->removeResource(client1Info, resources11);

        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, expected);

        // test complete removal with overshoot value
        resources11[0].value = 1000;
        mService->removeResource(client1Info, resources11);

        expected.clear();
        expected.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        expectEqResourceInfo(infos1.at(getId(mTestClient1)), kTestUid1, mTestClient1, expected);
    }

    void testOverridePid() {

        std::vector<MediaResourceParcel> resources;
        resources.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        resources.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 150));

        // ### secure codec can't coexist and secure codec can coexist with non-secure codec ###
        {
            addResource();
            updateConfig(false, true);

            // priority too low to reclaim resource
            ClientInfoParcel clientInfo{.pid = static_cast<int32_t>(kLowPriorityPid),
                                        .uid = static_cast<int32_t>(kTestUid1),
                                        .id = kLowPriorityClientId,
                                        .name = "none"};
            CHECK_STATUS_FALSE(mService->reclaimResource(clientInfo, resources, &result));

            // override Low Priority Pid with High Priority Pid
            mService->overridePid(kLowPriorityPid, kHighPriorityPid);
            CHECK_STATUS_TRUE(mService->reclaimResource(clientInfo, resources, &result));

            // restore Low Priority Pid
            mService->overridePid(kLowPriorityPid, -1);
            CHECK_STATUS_FALSE(mService->reclaimResource(clientInfo, resources, &result));
        }
    }

    void testMarkClientForPendingRemoval() {
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        ClientInfoParcel client2Info{.pid = static_cast<int32_t>(kTestPid2),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(mTestClient2),
                                     .name = "none"};
        ClientInfoParcel client3Info{.pid = static_cast<int32_t>(kTestPid2),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(mTestClient3),
                                     .name = "none"};
        {
            addResource();
            updateConfig(true, true);

            std::vector<MediaResourceParcel> resources;
            resources.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, 1));

            // Remove low priority clients
            mService->removeClient(client1Info);

            // no lower priority client
            CHECK_STATUS_FALSE(mService->reclaimResource(client2Info, resources, &result));
            EXPECT_EQ(false, toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            mService->markClientForPendingRemoval(client2Info);

            // client marked for pending removal from the same process got reclaimed
            CHECK_STATUS_TRUE(mService->reclaimResource(client2Info, resources, &result));
            EXPECT_EQ(false, toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_EQ(true, toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // clean up client 3 which still left
            mService->removeClient(client3Info);
        }

        {
            addResource();
            updateConfig(true, true);

            std::vector<MediaResourceParcel> resources;
            resources.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, 1));

            mService->markClientForPendingRemoval(client2Info);

            // client marked for pending removal from the same process got reclaimed
            // first, even though there are lower priority process
            CHECK_STATUS_TRUE(mService->reclaimResource(client2Info, resources, &result));
            EXPECT_EQ(false, toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_EQ(true, toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // lower priority client got reclaimed
            CHECK_STATUS_TRUE(mService->reclaimResource(client2Info, resources, &result));
            EXPECT_EQ(true, toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // clean up client 3 which still left
            mService->removeClient(client3Info);
        }

        {
            addResource();
            updateConfig(true, true);

            mService->markClientForPendingRemoval(client2Info);

            // client marked for pending removal got reclaimed
            EXPECT_TRUE(mService->reclaimResourcesFromClientsPendingRemoval(kTestPid2).isOk());
            EXPECT_EQ(false, toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_EQ(true, toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // No more clients marked for removal
            EXPECT_TRUE(mService->reclaimResourcesFromClientsPendingRemoval(kTestPid2).isOk());
            EXPECT_EQ(false, toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            mService->markClientForPendingRemoval(client3Info);

            // client marked for pending removal got reclaimed
            EXPECT_TRUE(mService->reclaimResourcesFromClientsPendingRemoval(kTestPid2).isOk());
            EXPECT_EQ(false, toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_EQ(false, toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_EQ(true, toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // clean up client 1 which still left
            mService->removeClient(client1Info);
        }
    }

    void testRemoveClient() {
        addResource();

        ClientInfoParcel client2Info{.pid = static_cast<int32_t>(kTestPid2),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(mTestClient2),
                                     .name = "none"};
        mService->removeClient(client2Info);

        const PidResourceInfosMap &map = mService->getResourceMap();
        EXPECT_EQ(2u, map.size());
        const ResourceInfos &infos1 = map.at(kTestPid1);
        const ResourceInfos &infos2 = map.at(kTestPid2);
        EXPECT_EQ(1u, infos1.size());
        EXPECT_EQ(1u, infos2.size());
        // mTestClient2 has been removed.
        EXPECT_EQ(mTestClient3, infos2.at(getId(mTestClient3)).client);
    }

    void testGetAllClients() {
        addResource();

        std::vector<ClientInfo> targetClients;
        MediaResource resource(MediaResource::Type::kSecureCodec,
                               MediaResource::SubType::kUnspecifiedSubType,
                               1);
        ResourceRequestInfo requestInfoHigh { kHighPriorityPid, kHighPriorityClientId, &resource};
        ResourceRequestInfo requestInfoMid { kMidPriorityPid, kMidPriorityClientId, &resource};
        ResourceRequestInfo requestInfoLow { kLowPriorityPid, kLowPriorityClientId, &resource};

        EXPECT_FALSE(mService->getAllClients_l(requestInfoLow, targetClients));
        // some higher priority process (e.g. kTestPid2) owns the resource, so getAllClients_l
        // will fail.
        EXPECT_FALSE(mService->getAllClients_l(requestInfoMid, targetClients));
        EXPECT_TRUE(mService->getAllClients_l(requestInfoHigh, targetClients));

        EXPECT_EQ(2u, targetClients.size());
        // (OK to require ordering in clients[], as the pid map is sorted)
        EXPECT_EQ(getId(mTestClient3), targetClients[0].mClientId);
        EXPECT_EQ(getId(mTestClient1), targetClients[1].mClientId);
    }

    // test set up
    // ---------------------------------------------------------------------------
    //   pid/priority          client/clientId       type               number
    // ---------------------------------------------------------------------------
    //   kTestPid1(30)         mTestClient1          secure codec       1
    //                                               graphic memory     200
    //                                               graphic memory     200
    // ---------------------------------------------------------------------------
    //   kTestPid2(20)         mTestClient2          non-secure codec   1
    //                                               graphic memory     300
    //                         ---------------------------------------------------
    //                         mTestClient3          secure codec       1
    //                                               graphic memory     100
    // ---------------------------------------------------------------------------
    //   kHighPriorityPid(10)  kHighPriorityClient   secure codec       1
    // ---------------------------------------------------------------------------
    // The kHighPriorityClient tries to reclaim request (after adding self)
    // This should pass (and shouldn't be considered as a new client trying to
    // reclaim from an existing client from same/higher priority process).
    void testSelfReclaimResourceSecure() {
        std::vector<MediaResourceParcel> resources;
        resources.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        resources.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 150));

        ClientInfoParcel lowPriorityClient{.pid = static_cast<int32_t>(kLowPriorityPid),
                                          .uid = static_cast<int32_t>(kTestUid2),
                                           .id = kLowPriorityClientId,
                                           .name = "none"};
        ClientInfoParcel midPriorityClient{.pid = static_cast<int32_t>(kMidPriorityPid),
                                           .uid = static_cast<int32_t>(kTestUid2),
                                           .id = kMidPriorityClientId,
                                           .name = "none"};
        // HighPriority process with client id kHighPriorityClientId.
        ClientInfoParcel highPriorityClient1{.pid = static_cast<int32_t>(kHighPriorityPid),
                                             .uid = static_cast<int32_t>(kTestUid2),
                                             .id = kHighPriorityClientId,
                                             .name = "none"};
        // HighPriority process with client id 0xABCD.
        ClientInfoParcel highPriorityClient2{.pid = static_cast<int32_t>(kHighPriorityPid),
                                             .uid = static_cast<int32_t>(kTestUid2),
                                             .id = 0xABCD,
                                             .name = "none"};

        addResource();

        // Add a secure codec resource for the highPriorityClient1.
        std::shared_ptr<IResourceManagerClient> testClient4 =
            createTestClient(kHighPriorityPid, kTestUid2);
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        mService->addResource(highPriorityClient1, testClient4, resources1);

        // secure codecs can't coexist and secure codec can't coexist with non-secure codec.
        updateConfig(false, false);

        // priority too low
        CHECK_STATUS_FALSE(mService->reclaimResource(lowPriorityClient, resources, &result));
        CHECK_STATUS_FALSE(mService->reclaimResource(midPriorityClient, resources, &result));

        // highPriorityClient2 tries to reclaim SecureCodec with Graphic memory.
        // This should fail as this process already has an instance of secure
        // codec through testClient4.
        CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient2, resources, &result));

        // highPriorityClient1 tries to reclaim SecureCodec with Graphic memory.
        // This should reclaim all secure and non-secure codecs.
        CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient1, resources, &result));
        EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

        // Make sure there is nothing left.
        CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient1, resources, &result));
    }

    void testReclaimResourceSecure() {
        std::vector<MediaResourceParcel> resources;
        resources.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        resources.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 150));

        ClientInfoParcel lowPriorityClient{.pid = static_cast<int32_t>(kLowPriorityPid),
                                          .uid = static_cast<int32_t>(kTestUid2),
                                           .id = kLowPriorityClientId,
                                           .name = "none"};
        ClientInfoParcel midPriorityClient{.pid = static_cast<int32_t>(kMidPriorityPid),
                                           .uid = static_cast<int32_t>(kTestUid2),
                                           .id = kMidPriorityClientId,
                                           .name = "none"};
        ClientInfoParcel highPriorityClient{.pid = static_cast<int32_t>(kHighPriorityPid),
                                            .uid = static_cast<int32_t>(kTestUid2),
                                            .id = kHighPriorityClientId,
                                            .name = "none"};

        // ### secure codec can't coexist and secure codec can coexist with non-secure codec ###
        {
            addResource();
            updateConfig(false, true);

            // priority too low
            CHECK_STATUS_FALSE(mService->reclaimResource(lowPriorityClient, resources, &result));
            CHECK_STATUS_FALSE(mService->reclaimResource(midPriorityClient, resources, &result));

            // reclaim all secure codecs
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // call again should reclaim one largest graphic memory from lowest process
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // nothing left
            CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient, resources, &result));
        }

        // ### secure codecs can't coexist and secure codec can't coexist with non-secure codec ###
        {
            addResource();
            updateConfig(false, false);

            // priority too low
            CHECK_STATUS_FALSE(mService->reclaimResource(lowPriorityClient, resources, &result));
            CHECK_STATUS_FALSE(mService->reclaimResource(midPriorityClient, resources, &result));

            // reclaim all secure and non-secure codecs
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // nothing left
            CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient, resources, &result));
        }

        // ### secure codecs can coexist but secure codec can't coexist with non-secure codec ###
        {
            addResource();
            updateConfig(true, false);

            // priority too low
            CHECK_STATUS_FALSE(mService->reclaimResource(lowPriorityClient, resources, &result));
            CHECK_STATUS_FALSE(mService->reclaimResource(midPriorityClient, resources, &result));

            // reclaim all non-secure codecs
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // call again should reclaim one largest graphic memory from lowest process
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // call again should reclaim another largest graphic memory from lowest process
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // nothing left
            CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient, resources, &result));
        }

        // ### secure codecs can coexist and secure codec can coexist with non-secure codec ###
        {
            addResource();
            updateConfig(true, true);

            // priority too low
            CHECK_STATUS_FALSE(mService->reclaimResource(lowPriorityClient, resources, &result));

            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            // one largest graphic memory from lowest process got reclaimed
            EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // call again should reclaim another graphic memory from lowest process
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // call again should reclaim another graphic memory from lowest process
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // nothing left
            CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient, resources, &result));
        }

        // ### secure codecs can coexist and secure codec can coexist with non-secure codec ###
        {
            addResource();
            updateConfig(true, true);

            std::vector<MediaResourceParcel> resources;
            resources.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));

            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            // secure codec from lowest process got reclaimed
            EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // call again should reclaim another secure codec from lowest process
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // no more secure codec, non-secure codec will be reclaimed.
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());
        }
    }

    void testReclaimResourceNonSecure() {
        std::vector<MediaResourceParcel> resources;
        resources.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, 1));
        resources.push_back(MediaResource(MediaResource::Type::kGraphicMemory, 150));

        ClientInfoParcel lowPriorityClient{.pid = static_cast<int32_t>(kLowPriorityPid),
                                          .uid = static_cast<int32_t>(kTestUid2),
                                           .id = kLowPriorityClientId,
                                           .name = "none"};
        ClientInfoParcel midPriorityClient{.pid = static_cast<int32_t>(kMidPriorityPid),
                                           .uid = static_cast<int32_t>(kTestUid2),
                                           .id = kMidPriorityClientId,
                                           .name = "none"};
        ClientInfoParcel highPriorityClient{.pid = static_cast<int32_t>(kHighPriorityPid),
                                            .uid = static_cast<int32_t>(kTestUid2),
                                            .id = kHighPriorityClientId,
                                            .name = "none"};

        // ### secure codec can't coexist with non-secure codec ###
        {
            addResource();
            updateConfig(true, false);

            // priority too low
            CHECK_STATUS_FALSE(mService->reclaimResource(lowPriorityClient, resources, &result));
            CHECK_STATUS_FALSE(mService->reclaimResource(midPriorityClient, resources, &result));

            // reclaim all secure codecs
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // call again should reclaim one graphic memory from lowest process
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // nothing left
            CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient, resources, &result));
        }


        // ### secure codec can coexist with non-secure codec ###
        {
            addResource();
            updateConfig(true, true);

            // priority too low
            CHECK_STATUS_FALSE(mService->reclaimResource(lowPriorityClient, resources, &result));

            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            // one largest graphic memory from lowest process got reclaimed
            EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // call again should reclaim another graphic memory from lowest process
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // call again should reclaim another graphic memory from lowest process
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // nothing left
            CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient, resources, &result));
        }

        // ### secure codec can coexist with non-secure codec ###
        {
            addResource();
            updateConfig(true, true);

            std::vector<MediaResourceParcel> resources;
            resources.push_back(MediaResource(MediaResource::Type::kNonSecureCodec, 1));

            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            // one non secure codec from lowest process got reclaimed
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // no more non-secure codec, secure codec from lowest priority process will be reclaimed
            CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, resources, &result));
            EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
            EXPECT_FALSE(toTestClient(mTestClient3)->checkIfReclaimedAndReset());

            // clean up client 3 which still left
            ClientInfoParcel clientInfo{.pid = static_cast<int32_t>(kTestPid2),
                                        .uid = static_cast<int32_t>(kTestUid2),
                                        .id = getId(mTestClient3),
                                        .name = "none"};
            mService->removeClient(clientInfo);
        }
    }

    void testGetLowestPriorityBiggestClient() {
        ClientInfo clientInfo;
        MediaResource resource(MediaResource::Type::kGraphicMemory,
                               MediaResource::SubType::kUnspecifiedSubType,
                               1);
        ResourceRequestInfo requestInfoHigh { kHighPriorityPid, kHighPriorityClientId, &resource};
        ResourceRequestInfo requestInfoLow { kLowPriorityPid, kLowPriorityClientId, &resource};
        EXPECT_FALSE(mService->getLowestPriorityBiggestClient_l(requestInfoHigh, clientInfo));

        addResource();

        EXPECT_FALSE(mService->getLowestPriorityBiggestClient_l(requestInfoLow, clientInfo));
        EXPECT_TRUE(mService->getLowestPriorityBiggestClient_l(requestInfoHigh, clientInfo));

        // kTestPid1 is the lowest priority process with MediaResource::Type::kGraphicMemory.
        // mTestClient1 has the largest MediaResource::Type::kGraphicMemory within kTestPid1.
        EXPECT_EQ(getId(mTestClient1), clientInfo.mClientId);
    }

    void testGetLowestPriorityPid() {
        int pid;
        int priority;
        TestProcessInfo processInfo;

        MediaResource::Type type = MediaResource::Type::kGraphicMemory;
        MediaResource::SubType subType = MediaResource::SubType::kUnspecifiedSubType;
        EXPECT_FALSE(mService->getLowestPriorityPid_l(type, subType, &pid, &priority));

        addResource();

        EXPECT_TRUE(mService->getLowestPriorityPid_l(type, subType, &pid, &priority));
        EXPECT_EQ(kTestPid1, pid);
        int priority1;
        processInfo.getPriority(kTestPid1, &priority1);
        EXPECT_EQ(priority1, priority);

        type = MediaResource::Type::kNonSecureCodec;
        EXPECT_TRUE(mService->getLowestPriorityPid_l(type, subType, &pid, &priority));
        EXPECT_EQ(kTestPid2, pid);
        int priority2;
        processInfo.getPriority(kTestPid2, &priority2);
        EXPECT_EQ(priority2, priority);
    }

    void testIsCallingPriorityHigher() {
        EXPECT_FALSE(mService->isCallingPriorityHigher_l(101, 100));
        EXPECT_FALSE(mService->isCallingPriorityHigher_l(100, 100));
        EXPECT_TRUE(mService->isCallingPriorityHigher_l(99, 100));
    }

    void testBatteryStats() {
        // reset should always be called when ResourceManagerService is created (restarted)
        EXPECT_EQ(1u, mSystemCB->eventCount());
        EXPECT_EQ(EventType::VIDEO_RESET, mSystemCB->lastEventType());

        // new client request should cause VIDEO_ON
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kBattery,
                                           MediaResource::SubType::kHwVideoCodec, 1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);
        EXPECT_EQ(2u, mSystemCB->eventCount());
        EXPECT_EQ(EventEntry({EventType::VIDEO_ON, kTestUid1}), mSystemCB->lastEvent());

        // each client should only cause 1 VIDEO_ON
        mService->addResource(client1Info, mTestClient1, resources1);
        EXPECT_EQ(2u, mSystemCB->eventCount());

        // new client request should cause VIDEO_ON
        std::vector<MediaResourceParcel> resources2;
        resources2.push_back(MediaResource(MediaResource::Type::kBattery,
                                           MediaResource::SubType::kHwVideoCodec, 2));
        ClientInfoParcel client2Info{.pid = static_cast<int32_t>(kTestPid2),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(mTestClient2),
                                     .name = "none"};
        mService->addResource(client2Info, mTestClient2, resources2);
        EXPECT_EQ(3u, mSystemCB->eventCount());
        EXPECT_EQ(EventEntry({EventType::VIDEO_ON, kTestUid2}), mSystemCB->lastEvent());

        // partially remove mTestClient1's request, shouldn't be any VIDEO_OFF
        mService->removeResource(client1Info, resources1);
        EXPECT_EQ(3u, mSystemCB->eventCount());

        // remove mTestClient1's request, should be VIDEO_OFF for kTestUid1
        // (use resource2 to test removing more instances than previously requested)
        mService->removeResource(client1Info, resources2);
        EXPECT_EQ(4u, mSystemCB->eventCount());
        EXPECT_EQ(EventEntry({EventType::VIDEO_OFF, kTestUid1}), mSystemCB->lastEvent());

        // remove mTestClient2, should be VIDEO_OFF for kTestUid2
        mService->removeClient(client2Info);
        EXPECT_EQ(5u, mSystemCB->eventCount());
        EXPECT_EQ(EventEntry({EventType::VIDEO_OFF, kTestUid2}), mSystemCB->lastEvent());
    }

    void testCpusetBoost() {
        // reset should always be called when ResourceManagerService is created (restarted)
        EXPECT_EQ(1u, mSystemCB->eventCount());
        EXPECT_EQ(EventType::VIDEO_RESET, mSystemCB->lastEventType());

        // new client request should cause CPUSET_ENABLE
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kCpuBoost, 1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);
        EXPECT_EQ(2u, mSystemCB->eventCount());
        EXPECT_EQ(EventType::CPUSET_ENABLE, mSystemCB->lastEventType());

        // each client should only cause 1 CPUSET_ENABLE
        mService->addResource(client1Info, mTestClient1, resources1);
        EXPECT_EQ(2u, mSystemCB->eventCount());

        // new client request should cause CPUSET_ENABLE
        std::vector<MediaResourceParcel> resources2;
        resources2.push_back(MediaResource(MediaResource::Type::kCpuBoost, 2));
        ClientInfoParcel client2Info{.pid = static_cast<int32_t>(kTestPid2),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(mTestClient2),
                                     .name = "none"};
        mService->addResource(client2Info, mTestClient2, resources2);
        EXPECT_EQ(3u, mSystemCB->eventCount());
        EXPECT_EQ(EventType::CPUSET_ENABLE, mSystemCB->lastEventType());

        // remove mTestClient2 should not cause CPUSET_DISABLE, mTestClient1 still active
        mService->removeClient(client2Info);
        EXPECT_EQ(3u, mSystemCB->eventCount());

        // remove 1 cpuboost from mTestClient1, should not be CPUSET_DISABLE (still 1 left)
        mService->removeResource(client1Info, resources1);
        EXPECT_EQ(3u, mSystemCB->eventCount());

        // remove 2 cpuboost from mTestClient1, should be CPUSET_DISABLE
        // (use resource2 to test removing more than previously requested)
        mService->removeResource(client1Info, resources2);
        EXPECT_EQ(4u, mSystemCB->eventCount());
        EXPECT_EQ(EventType::CPUSET_DISABLE, mSystemCB->lastEventType());
    }

    void testReclaimResources_withVideoCodec_reclaimsOnlyVideoCodec() {
        const std::shared_ptr<IResourceManagerClient>& audioImageTestClient = mTestClient1;
        const std::shared_ptr<IResourceManagerClient>& videoTestClient = mTestClient2;

        // Create an audio and image codec resource
        std::vector<MediaResourceParcel> audioImageResources;
        audioImageResources.push_back(createNonSecureAudioCodecResource());
        audioImageResources.push_back(createNonSecureImageCodecResource());
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kLowPriorityPid),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(audioImageTestClient),
                                     .name = "none"};
        mService->addResource(client1Info, audioImageTestClient, audioImageResources);

        // Fail to reclaim a video codec resource
        std::vector<MediaResourceParcel> reclaimResources;
        reclaimResources.push_back(createNonSecureVideoCodecResource());
        ClientInfoParcel highPriorityClient{.pid = static_cast<int32_t>(kHighPriorityPid),
                                            .uid = static_cast<int32_t>(kTestUid2),
                                            .id = kHighPriorityClientId,
                                            .name = "none"};
        CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient, reclaimResources, &result));

        // Now add a video codec resource
        std::vector<MediaResourceParcel> videoResources;
        videoResources.push_back(createNonSecureVideoCodecResource());
        ClientInfoParcel client2Info{.pid = static_cast<int32_t>(kLowPriorityPid),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(videoTestClient),
                                     .name = "none"};
        mService->addResource(client2Info, videoTestClient, videoResources);

        // Verify that the newly-created video codec resource can be reclaimed
        CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, reclaimResources, &result));

        // Verify that the audio and image resources are untouched
        EXPECT_FALSE(toTestClient(audioImageTestClient)->checkIfReclaimedAndReset());
        // But the video resource was reclaimed
        EXPECT_TRUE(toTestClient(videoTestClient)->checkIfReclaimedAndReset());
    }

    void testReclaimResources_withAudioCodec_reclaimsOnlyAudioCodec() {
        const auto & videoImageTestClient = mTestClient1;
        const auto & audioTestClient = mTestClient2;

        // Create a video and audio codec resource
        std::vector<MediaResourceParcel> videoImageResources;
        videoImageResources.push_back(createNonSecureVideoCodecResource());
        videoImageResources.push_back(createNonSecureImageCodecResource());
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kLowPriorityPid),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(videoImageTestClient),
                                     .name = "none"};
        mService->addResource(client1Info, videoImageTestClient, videoImageResources);

        // Fail to reclaim an audio codec resource
        std::vector<MediaResourceParcel> reclaimResources;
        reclaimResources.push_back(createNonSecureAudioCodecResource());
        ClientInfoParcel highPriorityClient{.pid = static_cast<int32_t>(kHighPriorityPid),
                                            .uid = static_cast<int32_t>(kTestUid2),
                                            .id = kHighPriorityClientId,
                                            .name = "none"};
        CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient, reclaimResources, &result));

        // Now add an audio codec resource
        std::vector<MediaResourceParcel> audioResources;
        audioResources.push_back(createNonSecureAudioCodecResource());
        ClientInfoParcel client2Info{.pid = static_cast<int32_t>(kLowPriorityPid),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(audioTestClient),
                                     .name = "none"};
        mService->addResource(client2Info, audioTestClient, audioResources);

        // Verify that the newly-created audio codec resource can be reclaimed
        CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, reclaimResources, &result));

        // Verify that the video and image resources are untouched
        EXPECT_FALSE(toTestClient(videoImageTestClient)->checkIfReclaimedAndReset());
        // But the audio resource was reclaimed
        EXPECT_TRUE(toTestClient(audioTestClient)->checkIfReclaimedAndReset());
    }

    void testReclaimResources_withImageCodec_reclaimsOnlyImageCodec() {
        const auto & videoAudioTestClient = mTestClient1;
        const auto & imageTestClient = mTestClient2;

        // Create a video and audio codec resource
        std::vector<MediaResourceParcel> videoAudioResources;
        videoAudioResources.push_back(createNonSecureVideoCodecResource());
        videoAudioResources.push_back(createNonSecureAudioCodecResource());
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kLowPriorityPid),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(videoAudioTestClient),
                                     .name = "none"};
        mService->addResource(client1Info, videoAudioTestClient, videoAudioResources);

        // Fail to reclaim an image codec resource
        std::vector<MediaResourceParcel> reclaimResources;
        reclaimResources.push_back(createNonSecureImageCodecResource());
        ClientInfoParcel highPriorityClient{.pid = static_cast<int32_t>(kHighPriorityPid),
                                            .uid = static_cast<int32_t>(kTestUid2),
                                            .id = kHighPriorityClientId,
                                            .name = "none"};
        CHECK_STATUS_FALSE(mService->reclaimResource(highPriorityClient, reclaimResources, &result));

        // Now add an image codec resource
        std::vector<MediaResourceParcel> imageResources;
        imageResources.push_back(createNonSecureImageCodecResource());
        ClientInfoParcel client2Info{.pid = static_cast<int32_t>(kLowPriorityPid),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(imageTestClient),
                                     .name = "none"};
        mService->addResource(client2Info, imageTestClient, imageResources);

        // Verify that the newly-created image codec resource can be reclaimed
        CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, reclaimResources, &result));

        // Verify that the video and audio resources are untouched
        EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
        // But the image resource was reclaimed
        EXPECT_TRUE(toTestClient(mTestClient2)->checkIfReclaimedAndReset());
    }

    void testReclaimResources_whenPartialResourceMatch_reclaims() {
        const int onlyUid = kTestUid1;
        const auto onlyClient = createTestClient(kLowPriorityPid, onlyUid);

        std::vector<MediaResourceParcel> ownedResources;
        ownedResources.push_back(createNonSecureVideoCodecResource());
        ownedResources.push_back(createGraphicMemoryResource(100));
        ClientInfoParcel onlyClientInfo{.pid = static_cast<int32_t>(kLowPriorityPid),
                                       .uid = static_cast<int32_t>(onlyUid),
                                       .id = getId(onlyClient),
                                       .name = "none"};
        mService->addResource(onlyClientInfo, onlyClient, ownedResources);

        // Reclaim an image codec instead of the video codec that is owned, but also reclaim
        // graphics memory, which will trigger the reclaim.
        std::vector<MediaResourceParcel> reclaimResources;
        reclaimResources.push_back(createNonSecureImageCodecResource());
        reclaimResources.push_back(createGraphicMemoryResource(100));
        ClientInfoParcel highPriorityClient{.pid = static_cast<int32_t>(kHighPriorityPid),
                                            .uid = static_cast<int32_t>(kTestUid2),
                                            .id = kHighPriorityClientId,
                                            .name = "none"};
        CHECK_STATUS_TRUE(mService->reclaimResource(highPriorityClient, reclaimResources, &result));

        // Verify that the video codec resources (including the needed graphic memory) is reclaimed
        EXPECT_TRUE(toTestClient(onlyClient)->checkIfReclaimedAndReset());
    }

    void testReclaimResourcesFromMarkedClients_removesBiggestMarkedClientForSomeResources() {
        // this test only uses one pid and one uid
        const int onlyPid = kTestPid1;
        const int onlyUid = kTestUid1;

        // secure video codec
        const auto smallSecureVideoMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largeSecureVideoMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largestSecureVideoActiveClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientA{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(smallSecureVideoMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientB{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largeSecureVideoMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientC{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largestSecureVideoActiveClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createSecureVideoCodecResource(1));
            mService->addResource(clientA, smallSecureVideoMarkedClient, resources);
            resources.clear();
            resources.push_back(createSecureVideoCodecResource(2));
            mService->addResource(clientB, largeSecureVideoMarkedClient, resources);
            resources.clear();
            resources.push_back(createSecureVideoCodecResource(3));
            mService->addResource(clientC, largestSecureVideoActiveClient, resources);
        }
        mService->markClientForPendingRemoval(clientA);
        mService->markClientForPendingRemoval(clientB);
        // don't mark the largest client

        // non-secure video codec
        const auto smallNonSecureVideoMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largeNonSecureVideoMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largestNonSecureVideoActiveClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientD{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(smallNonSecureVideoMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientE{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largeNonSecureVideoMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientF{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largestNonSecureVideoActiveClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createNonSecureVideoCodecResource(1));
            mService->addResource(clientD, smallNonSecureVideoMarkedClient, resources);
            resources.clear();
            resources.push_back(createNonSecureVideoCodecResource(2));
            mService->addResource(clientE, largeNonSecureVideoMarkedClient, resources);
            resources.clear();
            resources.push_back(createNonSecureVideoCodecResource(3));
            mService->addResource(clientF, largestNonSecureVideoActiveClient, resources);
        }
        mService->markClientForPendingRemoval(clientD);
        mService->markClientForPendingRemoval(clientE);
        // don't mark the largest client

        // secure audio codec
        const auto smallSecureAudioMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largeSecureAudioMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largestSecureAudioActiveClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientG{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(smallSecureAudioMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientH{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largeSecureAudioMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientI{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largestSecureVideoActiveClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createSecureAudioCodecResource(1));
            mService->addResource(clientG, smallSecureAudioMarkedClient, resources);
            resources.clear();
            resources.push_back(createSecureAudioCodecResource(2));
            mService->addResource(clientH, largeSecureAudioMarkedClient, resources);
            resources.clear();
            resources.push_back(createSecureAudioCodecResource(3));
            mService->addResource(clientI, largestSecureVideoActiveClient, resources);
        }
        mService->markClientForPendingRemoval(clientG);
        mService->markClientForPendingRemoval(clientH);
        // don't mark the largest client

        // non-secure audio codec
        const auto smallNonSecureAudioMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largeNonSecureAudioMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largestNonSecureAudioActiveClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientJ{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(smallNonSecureAudioMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientK{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largeNonSecureAudioMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientL{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largestNonSecureAudioActiveClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createNonSecureAudioCodecResource(1));
            mService->addResource(clientJ, smallNonSecureAudioMarkedClient, resources);
            resources.clear();
            resources.push_back(createNonSecureAudioCodecResource(2));
            mService->addResource(clientK, largeNonSecureAudioMarkedClient, resources);
            resources.clear();
            resources.push_back(createNonSecureAudioCodecResource(3));
            mService->addResource(clientL, largestNonSecureAudioActiveClient, resources);
        }
        mService->markClientForPendingRemoval(clientJ);
        mService->markClientForPendingRemoval(clientK);
        // don't mark the largest client

        // secure image codec
        const auto smallSecureImageMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largeSecureImageMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largestSecureImageActiveClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientM{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(smallSecureImageMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientN{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largeSecureImageMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientO{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largestSecureImageActiveClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createSecureImageCodecResource(1));
            mService->addResource(clientM, smallSecureImageMarkedClient, resources);
            resources.clear();
            resources.push_back(createSecureImageCodecResource(2));
            mService->addResource(clientN, largeSecureImageMarkedClient, resources);
            resources.clear();
            resources.push_back(createSecureImageCodecResource(3));
            mService->addResource(clientO, largestSecureImageActiveClient, resources);
        }
        mService->markClientForPendingRemoval(clientM);
        mService->markClientForPendingRemoval(clientN);
        // don't mark the largest client

        // non-secure image codec
        const auto smallNonSecureImageMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largeNonSecureImageMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largestNonSecureImageActiveClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientP{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(smallNonSecureImageMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientQ{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largeNonSecureImageMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientR{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largestNonSecureImageActiveClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createNonSecureImageCodecResource(1));
            mService->addResource(clientP, smallNonSecureImageMarkedClient, resources);
            resources.clear();
            resources.push_back(createNonSecureImageCodecResource(2));
            mService->addResource(clientQ, largeNonSecureImageMarkedClient, resources);
            resources.clear();
            resources.push_back(createNonSecureImageCodecResource(3));
            mService->addResource(clientR, largestNonSecureImageActiveClient, resources);
        }
        mService->markClientForPendingRemoval(clientP);
        mService->markClientForPendingRemoval(clientQ);
        // don't mark the largest client

        // graphic memory
        const auto smallGraphicMemoryMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largeGraphicMemoryMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largestGraphicMemoryActiveClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientS{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(smallGraphicMemoryMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientT{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largeGraphicMemoryMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientU{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largestGraphicMemoryActiveClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createGraphicMemoryResource(100));
            mService->addResource(clientS, smallGraphicMemoryMarkedClient, resources);
            resources.clear();
            resources.push_back(createGraphicMemoryResource(200));
            mService->addResource(clientT, largeGraphicMemoryMarkedClient, resources);
            resources.clear();
            resources.push_back(createGraphicMemoryResource(300));
            mService->addResource(clientU, largestGraphicMemoryActiveClient, resources);
        }
        mService->markClientForPendingRemoval(clientS);
        mService->markClientForPendingRemoval(clientT);
        // don't mark the largest client

        // DRM session
        const auto smallDrmSessionMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largeDrmSessionMarkedClient = createTestClient(onlyPid, onlyUid);
        const auto largestDrmSessionActiveClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientV{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(smallDrmSessionMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientW{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largeDrmSessionMarkedClient),
                                 .name = "none"};
        ClientInfoParcel clientX{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(largestDrmSessionActiveClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createDrmSessionResource(1));
            mService->addResource(clientV, smallDrmSessionMarkedClient, resources);
            resources.clear();
            resources.push_back(createDrmSessionResource(2));
            mService->addResource(clientW, largeDrmSessionMarkedClient, resources);
            resources.clear();
            resources.push_back(createDrmSessionResource(3));
            mService->addResource(clientX, largestDrmSessionActiveClient, resources);
        }
        mService->markClientForPendingRemoval(clientV);
        mService->markClientForPendingRemoval(clientW);
        // don't mark the largest client

        // battery
        const auto batteryMarkedClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientY{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(batteryMarkedClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createBatteryResource());
            mService->addResource(clientY, batteryMarkedClient, resources);
        }
        mService->markClientForPendingRemoval(clientY);

        // CPU boost
        const auto cpuBoostMarkedClient = createTestClient(onlyPid, onlyUid);
        ClientInfoParcel clientZ{.pid = static_cast<int32_t>(onlyPid),
                                 .uid = static_cast<int32_t>(onlyUid),
                                 .id = getId(cpuBoostMarkedClient),
                                 .name = "none"};
        {
            std::vector<MediaResourceParcel> resources;
            resources.push_back(createCpuBoostResource());
            mService->addResource(clientZ, cpuBoostMarkedClient, resources);
        }
        mService->markClientForPendingRemoval(clientZ);

        // now we expect that we only reclaim resources from the biggest marked client
        EXPECT_TRUE(mService->reclaimResourcesFromClientsPendingRemoval(onlyPid).isOk());
        // secure video codec
        EXPECT_FALSE(toTestClient(smallSecureVideoMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(largeSecureVideoMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(largestSecureVideoActiveClient)->checkIfReclaimedAndReset());
        // non-secure video codec
        EXPECT_FALSE(toTestClient(smallNonSecureVideoMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(largeNonSecureVideoMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(largestNonSecureVideoActiveClient)->checkIfReclaimedAndReset());
        // secure audio codec
        EXPECT_FALSE(toTestClient(smallSecureAudioMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(largeSecureAudioMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(largestSecureAudioActiveClient)->checkIfReclaimedAndReset());
        // non-secure audio codec
        EXPECT_FALSE(toTestClient(smallNonSecureAudioMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(largeNonSecureAudioMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(largestNonSecureAudioActiveClient)->checkIfReclaimedAndReset());
        // secure image codec
        EXPECT_FALSE(toTestClient(smallSecureImageMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(largeSecureImageMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(largestSecureImageActiveClient)->checkIfReclaimedAndReset());
        // non-secure image codec
        EXPECT_FALSE(toTestClient(smallNonSecureImageMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(largeNonSecureImageMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(largestNonSecureImageActiveClient)->checkIfReclaimedAndReset());
        // graphic memory
        EXPECT_FALSE(toTestClient(smallGraphicMemoryMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(largeGraphicMemoryMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(largestGraphicMemoryActiveClient)->checkIfReclaimedAndReset());
        // DRM session
        EXPECT_FALSE(toTestClient(smallDrmSessionMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(largeDrmSessionMarkedClient)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(largestDrmSessionActiveClient)->checkIfReclaimedAndReset());
        // battery is not expected to be reclaimed when marked as pending removal
        EXPECT_FALSE(toTestClient(batteryMarkedClient)->checkIfReclaimedAndReset());
        // CPU boost is not expected to be reclaimed when marked as pending removal
        EXPECT_FALSE(toTestClient(cpuBoostMarkedClient)->checkIfReclaimedAndReset());
    }

    inline void initClientConfigParcel(bool encoder, bool hw,
                                       int32_t width, int32_t height,
                                       int64_t id,
                                       const ClientInfoParcel& clientInfo,
                                       ClientConfigParcel& clientConfig) {
        clientConfig.codecType = hw? MediaResource::SubType::kHwVideoCodec :
                                     MediaResource::SubType::kSwVideoCodec;
        clientConfig.isEncoder = encoder;
        clientConfig.width = width;
        clientConfig.height = height;
        clientConfig.timeStamp = systemTime(SYSTEM_TIME_MONOTONIC) / 1000LL;
        clientConfig.id = id;
        clientConfig.clientInfo = clientInfo;
    }

    void testConcurrentCodecs() {
        std::shared_ptr<IResourceManagerClient> testClient4 =
            createTestClient(kTestPid1, kTestUid1);
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        ClientInfoParcel client2Info{.pid = static_cast<int32_t>(kTestPid2),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(mTestClient2),
                                     .name = "none"};
        ClientInfoParcel client3Info{.pid = static_cast<int32_t>(kTestPid2),
                                     .uid = static_cast<int32_t>(kTestUid2),
                                     .id = getId(mTestClient3),
                                     .name = "none"};
        ClientInfoParcel client4Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(testClient4),
                                     .name = "none"};
        ClientConfigParcel client1Config;
        ClientConfigParcel client2Config;
        ClientConfigParcel client3Config;
        ClientConfigParcel client4Config;

        // HW Video Encoder @ 1080P.
        initClientConfigParcel(true, true, 1920, 1080, 11111111,
                               client1Info, client1Config);
        // HW Video Decoder @ 4K.
        initClientConfigParcel(true, true, 2160, 3840, 22222222,
                               client2Info, client2Config);
        // SW Video Encoder @ 1080P.
        initClientConfigParcel(true, true, 1920, 1080, 33333333,
                               client3Info, client3Config);
        // SW Video Decoder @ 4K.
        initClientConfigParcel(true, true, 2160, 3840, 44444444,
                               client4Info, client4Config);

        // Start client1 at 1080P.
        mService->notifyClientStarted(client1Config);
        long peakPixelCountP1 = mService->getPeakConcurrentPixelCount(kTestPid1);
        long currentPixelCountP1 = mService->getCurrentConcurrentPixelCount(kTestPid1);
        EXPECT_TRUE(peakPixelCountP1 = client1Config.width * client1Config.height);
        EXPECT_TRUE(currentPixelCountP1 = client1Config.width * client1Config.height);

        // Stop client1.
        mService->notifyClientStopped(client1Config);
        peakPixelCountP1 = mService->getPeakConcurrentPixelCount(kTestPid1);
        currentPixelCountP1 = mService->getCurrentConcurrentPixelCount(kTestPid1);
        EXPECT_TRUE(peakPixelCountP1 == client1Config.width * client1Config.height);
        EXPECT_TRUE(currentPixelCountP1 == 0);

        // Start client1 at 1080P.
        mService->notifyClientStarted(client1Config);
        // Start client2 at 4K.
        mService->notifyClientStarted(client2Config);

        // Verify the Peak and Current Concurrent pixel count for both the process
        // (kTestPid1, kTestPid2)
        peakPixelCountP1 = mService->getPeakConcurrentPixelCount(kTestPid1);
        currentPixelCountP1 = mService->getCurrentConcurrentPixelCount(kTestPid1);
        long peakPixelCountP2 = mService->getPeakConcurrentPixelCount(kTestPid2);
        long currentPixelCountP2 = mService->getCurrentConcurrentPixelCount(kTestPid2);
        EXPECT_TRUE(peakPixelCountP1 == client1Config.width * client1Config.height);
        EXPECT_TRUE(currentPixelCountP1 == client1Config.width * client1Config.height);
        EXPECT_TRUE(peakPixelCountP2 == client2Config.width * client2Config.height);
        EXPECT_TRUE(currentPixelCountP2 == client2Config.width * client2Config.height);

        // Start client3 at 1080P.
        mService->notifyClientStarted(client3Config);
        // Start client4 at 4K.
        mService->notifyClientStarted(client4Config);

        // Verify the Peak and Current Concurrent pixel count for both the process
        // (kTestPid1, kTestPid2)
        peakPixelCountP1 = mService->getPeakConcurrentPixelCount(kTestPid1);
        currentPixelCountP1 = mService->getCurrentConcurrentPixelCount(kTestPid1);
        peakPixelCountP2 = mService->getPeakConcurrentPixelCount(kTestPid2);
        currentPixelCountP2 = mService->getCurrentConcurrentPixelCount(kTestPid2);
        EXPECT_TRUE(peakPixelCountP1 ==
            (client1Config.width * client1Config.height +
             client4Config.width * client4Config.height));
        EXPECT_TRUE(currentPixelCountP1 ==
            (client1Config.width * client1Config.height +
             client4Config.width * client4Config.height));
        EXPECT_TRUE(peakPixelCountP2 ==
            (client2Config.width * client2Config.height +
             client3Config.width * client3Config.height));
        EXPECT_TRUE(currentPixelCountP2 ==
            (client2Config.width * client2Config.height +
             client3Config.width * client3Config.height));

        // Stop client4
        mService->notifyClientStopped(client4Config);
        currentPixelCountP1 = mService->getCurrentConcurrentPixelCount(kTestPid1);
        EXPECT_TRUE(currentPixelCountP1 == client1Config.width * client1Config.height);

        // Stop client1
        mService->notifyClientStopped(client1Config);

        // Stop client2
        mService->notifyClientStopped(client2Config);
        currentPixelCountP2 = mService->getCurrentConcurrentPixelCount(kTestPid2);
        EXPECT_TRUE(currentPixelCountP2 == client3Config.width * client3Config.height);
        // Stop client3
        mService->notifyClientStopped(client3Config);

        // Verify the Peak and Current Concurrent pixel count for both the process
        // (kTestPid1, kTestPid2)
        peakPixelCountP1 = mService->getPeakConcurrentPixelCount(kTestPid1);
        currentPixelCountP1 = mService->getCurrentConcurrentPixelCount(kTestPid1);
        peakPixelCountP2 = mService->getPeakConcurrentPixelCount(kTestPid2);
        currentPixelCountP2 = mService->getCurrentConcurrentPixelCount(kTestPid2);
        EXPECT_TRUE(peakPixelCountP1 ==
            (client1Config.width * client1Config.height +
             client4Config.width * client4Config.height));
        EXPECT_TRUE(currentPixelCountP1 == 0);
        EXPECT_TRUE(peakPixelCountP2 ==
            (client2Config.width * client2Config.height +
             client3Config.width * client3Config.height));
        EXPECT_TRUE(currentPixelCountP2 == 0);
    }

    void addNonSecureVideoCodecResource(const std::shared_ptr<IResourceManagerClient>& client,
                                        std::vector<ClientInfoParcel>& infos) {
        std::vector<MediaResourceParcel> resources;
        resources.push_back(createNonSecureVideoCodecResource(1));

        TestClient* testClient = toTestClient(client);
        ClientInfoParcel clientInfo {.pid = static_cast<int32_t>(testClient->pid()),
                                     .uid = static_cast<int32_t>(testClient->uid()),
                                     .id = getId(client),
                                     .name = "none",
                                     .importance = testClient->clientImportance()};
        mService->addResource(clientInfo, client, resources);
        infos.push_back(clientInfo);
    }

    bool doReclaimResource(const ClientInfoParcel& clientInfo,
                           const std::vector<MediaResourceParcel>* hwResources = nullptr) {
        bool result = false;
        std::vector<MediaResourceParcel> reclaimResources;
        reclaimResources.push_back(createNonSecureVideoCodecResource(1));
        if (hwResources && !hwResources->empty()) {
            reclaimResources.insert(reclaimResources.end(),
                                    hwResources->begin(),
                                    hwResources->end());
        }
        bool success = mService->reclaimResource(clientInfo, reclaimResources, &result).isOk();
        return success && result;
    }

    // Verifies the resource reclaim policies
    // - this verifies the reclaim policies based on:
    //   - process priority (oom score)
    //   - client priority
    void testReclaimPolicies() {
        // Create 3 clients with codec importance high, mid and low for a low
        // priority pid.
        std::vector<std::shared_ptr<IResourceManagerClient>> lowPriPidClients;
        lowPriPidClients.push_back(
            createTestClient(kLowPriorityPid, kTestUid1, kHighestCodecImportance));
        lowPriPidClients.push_back(
            createTestClient(kLowPriorityPid, kTestUid1, kMidCodecImportance));
        lowPriPidClients.push_back(
            createTestClient(kLowPriorityPid, kTestUid1, kLowestCodecImportance));

        // Create 3 clients with codec importance high, mid and low for a high
        // priority pid.
        std::vector<std::shared_ptr<IResourceManagerClient>> highPriPidClients;
        highPriPidClients.push_back(
            createTestClient(kHighPriorityPid, kTestUid2, kHighestCodecImportance));
        highPriPidClients.push_back(
            createTestClient(kHighPriorityPid, kTestUid2, kMidCodecImportance));
        highPriPidClients.push_back(
            createTestClient(kHighPriorityPid, kTestUid2, kLowestCodecImportance));

        // Add non secure video codec resources for all the 3 clients of low priority pid.
        std::vector<ClientInfoParcel> lowPriPidClientInfos;
        for (auto& client : lowPriPidClients) {
            addNonSecureVideoCodecResource(client, lowPriPidClientInfos);
        }
        // Add non secure video codec resources for all the 3 clients of high priority pid.
        std::vector<ClientInfoParcel> highPriPidClientInfos;
        for (auto& client : highPriPidClients) {
            addNonSecureVideoCodecResource(client, highPriPidClientInfos);
        }

        // 1. Set reclaim policy as "Process Priority".
        // - A process should be reclaiming from:
        //    - a lower priority process if there is any
        //    - else fail.
        mService->setReclaimPolicy(true /*process priority*/, false /*codec importance*/);

        // 1.A:
        // - high priority process should be able to reclaim successfully.
        // - A process should be reclaiming from the low priority process.
        EXPECT_TRUE(doReclaimResource(highPriPidClientInfos[0]));
        // Verify that the high priority pid's clients are untouched.
        bool success = true;
        for (auto& client : highPriPidClients) {
            if (toTestClient(client)->checkIfReclaimedAndReset()) {
                success = false;
                break;
            }
        }
        EXPECT_TRUE(success);
        // Verify that the one of the client from the low priority pid has been reclaimed.
        success = false;
        for (auto& client : lowPriPidClients) {
            if (toTestClient(client)->checkIfReclaimedAndReset()) {
                success = true;
                break;
            }
        }
        EXPECT_TRUE(success);

        // 1.B:
        // - low priority process should fail to reclaim.
        EXPECT_FALSE(doReclaimResource(lowPriPidClientInfos[0]));

        // 2. Set reclaim policy as "Client Importance".
        // - A process should be reclaiming from:
        //    - a lower priority client from the same process if any
        //    - else fail.
        mService->setReclaimPolicy(false /*process priority*/, true /*codec importance*/);

        // 2.A:
        // - high priority process should be able to reclaim successfully.
        // - Process should be reclaiming from a lower priority client from the
        // same process.
        EXPECT_TRUE(doReclaimResource(highPriPidClientInfos[0]));
        // Verify that the low priority pid's clients are untouched.
        success = true;
        for (auto& client : lowPriPidClients) {
            if (toTestClient(client)->checkIfReclaimedAndReset()) {
                success = false;
                break;
            }
        }
        EXPECT_TRUE(success);
        // Verify that the one of the low priority client from the high priority
        // pid has been reclaimed.
        success = false;
        for (auto& client : highPriPidClients) {
            if (toTestClient(client)->checkIfReclaimedAndReset()) {
                success = true;
                break;
            }
        }
        EXPECT_TRUE(success);

        // 2.B:
        // - high priority process should be able to reclaim successfully.
        // - Process should be reclaiming from a lower priority client from the
        // same process.
        EXPECT_TRUE(doReclaimResource(lowPriPidClientInfos[0]));
        // Verify that the high priority pid's clients are untouched.
        success = true;
        for (auto& client : highPriPidClients) {
            if (toTestClient(client)->checkIfReclaimedAndReset()) {
                success = false;
                break;
            }
        }
        EXPECT_TRUE(success);
        // Verify that the one of the low priority client from the low priority
        // pid has been reclaimed.
        success = false;
        for (auto& client : lowPriPidClients) {
            if (toTestClient(client)->checkIfReclaimedAndReset()) {
                success = true;
                break;
            }
        }
        EXPECT_TRUE(success);

        // 2.C:
        // - lowest priority client from high priority process should fail to reclaim.
        EXPECT_FALSE(doReclaimResource(highPriPidClientInfos[2]));

        // 2.D:
        // - lowest priority client from low priority process should fail to reclaim.
        EXPECT_FALSE(doReclaimResource(lowPriPidClientInfos[2]));

        // 3. Set reclaim policy as "Process Priority and Client Importance".
        // - A process should be reclaiming from:
        //    - a lower priority process if there is any
        //    - else a lower priority client from the same process if any
        //    - else fail.
        mService->setReclaimPolicy(true /*process priority*/, true /*codec importance*/);

        // Remove all clients from the low priority process so that we have
        // only one process (with high priority) with all the resources.
        for (const auto& clientInfo : lowPriPidClientInfos) {
            mService->removeClient(clientInfo);
        }
        lowPriPidClientInfos.clear();
        lowPriPidClients.clear();
        // 3.A:
        // - high priority process should be able to reclaim successfully.
        EXPECT_TRUE(doReclaimResource(highPriPidClientInfos[0]));
        // Verify that the one of the client from the high priority pid has been reclaimed.
        success = false;
        for (auto& client : highPriPidClients) {
            if (toTestClient(client)->checkIfReclaimedAndReset()) {
                success = true;
                break;
            }
        }
        EXPECT_TRUE(success);

        // 3.B, set the policy back to ReclaimPolicyProcessPriority
        mService->setReclaimPolicy(true /*process priority*/, false /*codec importance*/);

        // Since there is only one process, the reclaim should fail.
        EXPECT_FALSE(doReclaimResource(highPriPidClientInfos[0]));

        // 4. Set reclaim policy as "Process Priority and Client Importance".
        // - A process should be reclaiming from:
        //    - from a lower priority process if there are any
        //    - else from a lower priority client from the same process if there are any
        //    - else fail.
        mService->setReclaimPolicy(true /*process priority*/, true /*codec importance*/);

        // Remove all clients from the high priority process so that we can
        // start a new/fresh resource allocation.
        for (const auto& clientInfo : highPriPidClientInfos) {
            mService->removeClient(clientInfo);
        }
        highPriPidClientInfos.clear();
        highPriPidClients.clear();

        // Create 3 clients with codec importance high for a low priority pid.
        lowPriPidClients.push_back(
            createTestClient(kLowPriorityPid, kTestUid1, kHighestCodecImportance));
        lowPriPidClients.push_back(
            createTestClient(kLowPriorityPid, kTestUid1, kHighestCodecImportance));
        lowPriPidClients.push_back(
            createTestClient(kLowPriorityPid, kTestUid1, kHighestCodecImportance));

        // Create 3 clients with codec importance low for a high priority pid.
        highPriPidClients.push_back(
            createTestClient(kHighPriorityPid, kTestUid2, kLowestCodecImportance));
        highPriPidClients.push_back(
            createTestClient(kHighPriorityPid, kTestUid2, kLowestCodecImportance));
        highPriPidClients.push_back(
            createTestClient(kHighPriorityPid, kTestUid2, kLowestCodecImportance));

        // Add non secure video codec resources for all the 3 clients of low priority pid.
        for (auto& client : lowPriPidClients) {
            addNonSecureVideoCodecResource(client, lowPriPidClientInfos);
        }
        // Add non secure video codec resources for all the 3 clients of high priority pid.
        for (auto& client : highPriPidClients) {
            addNonSecureVideoCodecResource(client, highPriPidClientInfos);
        }

        // 4.A:
        // - high priority process should be able to reclaim successfully.
        EXPECT_TRUE(doReclaimResource(highPriPidClientInfos[0]));
        // Since all clients are of same priority with in high priority process,
        // none of the clients should be reclaimed.
        success = true;
        for (auto& client : highPriPidClients) {
            if (toTestClient(client)->checkIfReclaimedAndReset()) {
                success = false;
                break;
            }
        }
        EXPECT_TRUE(success);
        // Verify that the one of the client from the low priority pid has been reclaimed.
        success = false;
        for (auto& client : lowPriPidClients) {
            if (toTestClient(client)->checkIfReclaimedAndReset()) {
                success = true;
                break;
            }
        }
        EXPECT_TRUE(success);

        // 4.B, set the policy back to ReclaimPolicyProcessPriority
        // If low priority process tries to reclaim, it should fail as there
        // aren't any lower priority clients or lower priority processes.
        EXPECT_FALSE(doReclaimResource(lowPriPidClientInfos[0]));
    }

    // Gets count types of HW resources starting at the type startType.
    // Each resource count will be random of range {minValue..maxValue}
    std::vector<MediaResourceParcel> getHwResources(
            uint32_t count,
            int32_t startType,
            uint32_t minValue,
            uint32_t maxValue
            ) {
        // Make sure minValue <= maxValue
        minValue = std::min(minValue, maxValue);
        maxValue = std::max(minValue, maxValue);

        // Obtain a random seed from the OS
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> distrib(minValue, maxValue);

        std::vector<MediaResourceParcel> resources(count);
        for (size_t index = 0; index < count; ++index) {
            MediaResourceParcel res;
            res.type = static_cast<MediaResourceType>(startType + index);
            res.value = distrib(gen);
            resources[index] = res;
        }

        return resources;
    }

    // Add resources from rhs into lhs ==> lhs = lhs + rhs;
    void addResources(const std::vector<MediaResourceParcel>& rhs,
                      std::vector<MediaResourceParcel>& lhs) {
        for (MediaResourceParcel& res : lhs) {
            auto found = std::find_if(rhs.begin(), rhs.end(),
                                      [res](const MediaResourceParcel& item) {
                                          return item.type == res.type; });

            if (found != rhs.end() && found->value > 0) {
                res.value += found->value;
            }
        }
        if (lhs.empty()) {
            lhs = rhs;
        }
    }

    // Subtract resources in rhs from lhs ==> lhs = lhs - rhs;
    void subtractResources(const std::vector<MediaResourceParcel>& rhs,
                           std::vector<MediaResourceParcel>& lhs) {
        for (MediaResourceParcel& res : lhs) {
            auto found = std::find_if(rhs.begin(), rhs.end(),
                                      [res](const MediaResourceParcel& item) {
                                          return item.type == res.type; });

            if (found != rhs.end() && found->value > 0) {
                res.value -= found->value;
            }
        }
    }

    void displayResources(const char* what, const std::vector<MediaResourceParcel>& resources) {
        std::stringstream debug;
        debug << what << ": ";
        for (const MediaResourceParcel& res : resources) {
            debug << "{ " << static_cast<int32_t>(res.type) << " : " << res.value << " } ";
        }
        ALOGI("%s", debug.str().c_str());
    }

    // Compare the locally tracked resources with the tracked resources by the RM.
    void validateResourceUsage(const std::vector<MediaResourceParcel>& trackAddedResources) {
        // Query the RM about current resource usage.
        std::vector<MediaResourceParcel> currentResourceUsage;
        mService->getMediaResourceUsageReport(&currentResourceUsage);
        displayResources("Current Resources", currentResourceUsage);

        // If we subtract the resources added, it should be left with 0 now.
        subtractResources(trackAddedResources, currentResourceUsage);
        displayResources("To Verify Resources", currentResourceUsage);

        // Create a set of added HW resource types.
        std::set<MediaResourceType> addedResourceTypes;
        for (const auto& res : trackAddedResources) {
            addedResourceTypes.insert(res.type);
        }

        for (const auto& res : currentResourceUsage) {
            if (addedResourceTypes.find(res.type) == addedResourceTypes.end()) {
                // Ignore the resource thats not added by us now.
                continue;
            }
            bool isZero = (res.value == 0);
            if (!isZero) {
                ALOGE("%s: Expected resource [%d] to be 0 but its %lld",
                      __func__, res.type, (long long)res.value);
                EXPECT_TRUE(isZero);
            }
        }
    }

    // Update each resource by given amount (increasing OR decreasing).
    void updateAllResources(std::vector<MediaResourceParcel>& resources,
                            int updateAmount) {
        std::transform(resources.begin(), resources.end(),
                       resources.begin(),
                       [updateAmount](MediaResourceParcel& res) {
                           res.value += updateAmount;
                           return res;
                       });
    }

    // Update each resource by given amount and verify the result
    void updateAllAndVerify(const ClientInfoParcel& clientInfo,
                           std::vector<MediaResourceParcel>& resources,
                           std::vector<MediaResourceParcel>& trackAddedResources,
                           int updateAmount) {
        updateAllResources(resources, updateAmount);
        updateAllResources(trackAddedResources, updateAmount);
        mService->updateResource(clientInfo, resources);
        displayResources("Resources", resources);

        // We expect trackAddedResources and current resource usage to be the same.
        validateResourceUsage(trackAddedResources);
    }

    // Update the resource from oldResources to newResources.
    // The newResources could have some resources missing compared to oldResources
    // OR may have additional resources thatn oldResources.
    void updateResource(const ClientInfoParcel& clientInfo,
                        const std::vector<MediaResourceParcel>& oldResources,
                        std::vector<MediaResourceParcel>& newResources,
                        std::vector<MediaResourceParcel>& trackAddedResources) {
      std::vector<MediaResourceParcel> removedResources;
        // Look for resources that aren't required anymore.
        for (const MediaResourceParcel& oldRes : oldResources) {
            auto found = std::find_if(newResources.begin(),
                                      newResources.end(),
                                      [oldRes](const MediaResourceParcel& newRes) {
                                          return oldRes.type == newRes.type; });

            // If this old resource isn't found in updated resources, that means its
            // not required anymore.
            // Set the count to 0, so that it will be removed from the RM.
            if (found == newResources.end()) {
                // Add this to list of removed resources.
                removedResources.push_back(oldRes);
                MediaResourceParcel res = oldRes;
                res.value = 0;
                newResources.push_back(res);
            }
        }

        if (!removedResources.empty()) {
            // Remove those resources from the trackAddedResources.
            subtractResources(removedResources, trackAddedResources);
        }

        // Update with new resources.
        mService->updateResource(clientInfo, newResources);
        displayResources("Resources", newResources);

        // We expect trackAddedResources and current resource usage to be the same.
        validateResourceUsage(trackAddedResources);
    }

    // Verifies the resource usage among all clients.
    // - adds certain hardware resources and ensures that the resource usage
    // matches.
    // - updates the resources (after adding some resources) and verifies the
    // resource usage.
    // - update uses 3 different scenarios:
    //    - update all the added resources (increase or decrease)
    //    - update some of the added resources ((increase or decrease)
    //    - update all the added resources and add additional resources (increase or decrease)
    //    - while updating some, remove some resources.
    //
    void testResourceUsage() {
        // Create 2 clients for a low priority pid.
        std::vector<std::shared_ptr<IResourceManagerClient>> lowPriPidClients;
        lowPriPidClients.push_back(createTestClient(kLowPriorityPid, kTestUid1));
        lowPriPidClients.push_back(createTestClient(kLowPriorityPid, kTestUid1));
        // Create 2 clients for a high priority pid.
        std::vector<std::shared_ptr<IResourceManagerClient>> highPriPidClients;
        highPriPidClients.push_back(createTestClient(kHighPriorityPid, kTestUid2));
        highPriPidClients.push_back(createTestClient(kHighPriorityPid, kTestUid2));

        // Add non secure video codec resources for all these clients.
        std::vector<ClientInfoParcel> clientInfos;
        for (auto& client : lowPriPidClients) {
            addNonSecureVideoCodecResource(client, clientInfos);
        }
        // Add non secure video codec resources for all the 3 clients of high priority pid.
        for (auto& client : highPriPidClients) {
            addNonSecureVideoCodecResource(client, clientInfos);
        }

        // Now randomly add some HW resources for these clients.
        // In trackAddedResources, we are tracking all the resources locally
        // and we will compare that with what RM tracks to verify
        std::vector<MediaResourceParcel> trackAddedResources;
        std::vector<MediaResourceParcel> resources;
        for (auto& clientInfo : clientInfos) {
            // Gets 5 types of HW resources of random count (10 - 100)
            resources = getHwResources(5, sHwResourceType, 10, 100);
            mService->addResource(clientInfo, nullptr, resources);
            addResources(resources, trackAddedResources);
            displayResources("Added Resources", resources);
            displayResources("Total Added Resources", trackAddedResources);
        }

        // We expect trackAddedResources to be same as current resource usage
        validateResourceUsage(trackAddedResources);

        // For one of the client, start updating resources.
        const ClientInfoParcel& lastClientInfo = clientInfos[clientInfos.size() - 1];

        // Now update the resources by adding a new resource type for the selected client.
        MediaResourceParcel newResource {
              .type = static_cast<MediaResourceType>(sHwResourceType + 6),
              .value = 100};
        {
            std::vector<MediaResourceParcel> newTrackedResources = trackAddedResources;
            newTrackedResources.push_back(newResource);
            std::vector<MediaResourceParcel> newResources = resources;
            newResources.push_back(newResource);
            updateResource(lastClientInfo, resources, newResources, newTrackedResources);
        }

        // Update the resources for the selected client by increasing the amount by
        // 10 for all the resources.
        int updateAmount = 10;
        updateAllAndVerify(lastClientInfo, resources, trackAddedResources, updateAmount);

        // Update the resources for the selected client by decreasing the count by 5
        // for all the resources.
        updateAmount = -5;
        updateAllAndVerify(lastClientInfo, resources, trackAddedResources, updateAmount);

        // Now update the resources by removing one resource type completely.
        for (size_t index = 0; index < resources.size(); ++index) {
            std::vector<MediaResourceParcel> newResources = resources;
            std::vector<MediaResourceParcel> newTrackedResources = trackAddedResources;
            newResources.erase(newResources.begin() + index);
            updateResource(lastClientInfo, resources, newResources, newTrackedResources);
        }

        // Now update the resources by removing one resource at a time until it exhausts.
        std::vector<MediaResourceParcel> newResources = resources;
        for (size_t index = 1; index < newResources.size(); ++index) {
            std::vector<MediaResourceParcel> newTrackedResources = trackAddedResources;
            newResources.pop_back();
            updateResource(lastClientInfo, resources, newResources, newTrackedResources);
        }
    }

    // For reach resources in resources, check if fromResources has enough resources.
    bool hasEnoughResources(const std::vector<MediaResourceParcel>& resources,
                            const std::vector<MediaResourceParcel>& fromResources) {
        for (const auto& resource : resources) {
            auto found = std::find_if(fromResources.begin(),
                                      fromResources.end(),
                                      [resource] (const MediaResourceParcel& item) {
                                          return item.type == resource.type;
                                      });

            // If we don't have this resource type available OR if the available
            // resource isn't enough terminate the loop.
            if (found == fromResources.end() || found->value < resource.value) {
                // Not enough resources.
                return false;
            }
        }

        // We have enough resources.
        return true;
    }

    // Check if RM has enough resources available
    bool doRMHasEnoughResources(const std::vector<MediaResourceParcel>& hwResources) {
        std::vector<MediaResourceParcel> availableResources = mService->getAvailableResource();
        return hasEnoughResources(hwResources, availableResources);
    }

    // Add given resources only if that doesn't exceed the global system/hw resources.
    // But if addForcibly is set to true, add the resources anyway.
    // returns true only when the resources were added successfully and not
    // forcibly.
    bool tryAddingResources(const ClientInfoParcel& clientInfo,
                            const std::vector<MediaResourceParcel>& resources,
                            bool addForcibly = false) {
        bool rmHasResources = doRMHasEnoughResources(resources);
        if (rmHasResources || addForcibly) {
            mService->addResource(clientInfo, nullptr, resources);
            if (!rmHasResources && addForcibly) {
                ALOGI("%s: Forcibly added the resources", __func__);
                return false;
            }
            return true;
        }

        return false;
    }

    // Compare Global resources with the total resources tracked by the RM
    // total = {used} + {available}
    void validateGlobalAndTotalResources(
            const std::vector<MediaResourceParcel>& globalResources) {
        // Get the current available resources and used resources.
        std::vector<MediaResourceParcel> availableResources = mService->getAvailableResource();
        std::vector<MediaResourceParcel> currentResourceUsage;
        mService->getMediaResourceUsageReport(&currentResourceUsage);
        displayResources("Current Resource Usage", currentResourceUsage);
        displayResources("RM Available Resources", availableResources);

        // Verify that globalResources = used resources + available resources
        std::vector<MediaResourceParcel> totalResources = currentResourceUsage;
        addResources(availableResources, totalResources);
        displayResources("Total Resources", totalResources);
        displayResources("Global Resources", globalResources);

        bool success = true;
        for (const auto& resource : globalResources) {
            auto found = std::find_if(totalResources.begin(),
                                      totalResources.end(),
                                      [resource] (const MediaResourceParcel& item) {
                                          return item.type == resource.type;
                                      });

            if (found == totalResources.end() || found->value != resource.value) {
                // Either not found OR not the same.
                success = false;
                break;
            }
        }

        if (!success) {
            ALOGE("%s: Global Resources != {Available Resources + Used Resources}", __func__);
        }
        EXPECT_TRUE(success);
    }

    // Add a client with hw resources to RM.
    bool addClientWithHwResources(const std::shared_ptr<IResourceManagerClient>& client,
                                  const ClientInfoParcel& clientInfo) {
        // Add it as a non-secure codec first.
        std::vector<MediaResourceParcel> resources;
        resources.push_back(createNonSecureVideoCodecResource(1));
        mService->addResource(clientInfo, client, resources);

        // Add 5 types of HW resources of random count (10 - 20)
        resources = getHwResources(5, sHwResourceType, 10, 20);
        // Try until it's successfully added OR max attempts
        int maxAttempts = kMaxAttempts;
        while (maxAttempts-- > 0 ) {
            if (tryAddingResources(clientInfo, resources)) {
                break;
            }
        }

        return (maxAttempts >= 0);
    }

    // Track and validate the available system resources.
    // - register system/hardware resources with the RM service
    // - get available resources and ensure it matches.
    // - add resources and validate the available resources
    // - reclaim resources and validate the available resources
    // - validate and verify isResourceAvailable after add/reclaim resources
    // - verify resource tracking matches with the expectations.
    //
    void testTrackAvailableResources() {
        // Gets 5 types of HW resources of random count (100 - 200)
        std::vector<MediaResourceParcel> globalResources = getHwResources(
                5, sHwResourceType, 100, 200);

        // Register them as system resources.
        mService->registerSystemResource(globalResources);
        validateGlobalAndTotalResources(globalResources);

        // Create 2 clients for a low priority pid.
        std::vector<std::shared_ptr<IResourceManagerClient>> lowPriPidClients;
        lowPriPidClients.push_back(createTestClient(kLowPriorityPid, kTestUid1));
        lowPriPidClients.push_back(createTestClient(kLowPriorityPid, kTestUid1));
        // Create 2 clients for a high priority pid.
        std::vector<std::shared_ptr<IResourceManagerClient>> highPriPidClients;
        highPriPidClients.push_back(createTestClient(kHighPriorityPid, kTestUid2));
        highPriPidClients.push_back(createTestClient(kHighPriorityPid, kTestUid2));

        // Add non secure video codec resources for all these clients.
        std::vector<ClientInfoParcel> clientInfos;
        for (const auto& client : lowPriPidClients) {
            addNonSecureVideoCodecResource(client, clientInfos);
        }
        for (const auto& client : highPriPidClients) {
            addNonSecureVideoCodecResource(client, clientInfos);
        }

        int events = 0;  // to track total resource events
        int matches = 0; // to track all matching events.
        // Now randomly add some HW resources for these clients.
        // And compare available + used resources with the global resources.
        bool reachedAddResourcesLimit = false;
        bool performedNegativeReclaim = false;
        std::vector<MediaResourceParcel> resourcesToAdd;   // resources to add
        std::vector<MediaResourceParcel> currentResourceUsage; // Current resource usage.
        std::vector<MediaResourceParcel> reclaimResources; // resource to reclaim

        int loopCount = 0;
        int failedMatches = 0;
        int lastMatches = 0;
        bool addedResourcesToAllClients = false;

        for (size_t clientIndex = 0; loopCount < kMaxAttempts; ++loopCount) {
            const ClientInfoParcel& clientInfo = clientInfos[clientIndex];
            // Gets 5 types of HW resources of random count (10 - 20)
            resourcesToAdd = getHwResources(5, sHwResourceType, 10, 20);
            if (tryAddingResources(clientInfo, resourcesToAdd)) {
                if (!addedResourcesToAllClients && clientIndex == clientInfos.size() - 1) {
                    addedResourcesToAllClients = true;
                }
                clientIndex = (clientIndex + 1) % clientInfos.size();
                // Get the resource tracking metrics.
                mService->getResourceTrackingDetails(&events, &matches);
                // We expected last resource tracking to be successful.
                if (matches != lastMatches + 1) {
                    ALOGE("%s: The resource tracking should have been successful "
                          "Last Resource Matches(%d) vs Current Resource Matches(%d)",
                          __func__, lastMatches, matches);
                    failedMatches++;
                }
                EXPECT_TRUE(matches == lastMatches + 1);
                lastMatches = matches;

                displayResources("Added Resources", resourcesToAdd);
                validateGlobalAndTotalResources(globalResources);
            } else {
                // We have added enough resources to get closer to HW/System resources limit.
                reachedAddResourcesLimit = true;
            }

            // Make sure all clients have been added with hw resources before attempting reclaim.
            if (!addedResourcesToAllClients) {
                continue;
            }

            // Gets 5 types of HW resources of random count (1 - 10) to reclaim
            reclaimResources = getHwResources(5, sHwResourceType, 1, 10);
            // Make sure reclaimResources <= all the added resources
            mService->getMediaResourceUsageReport(&currentResourceUsage);
            if (!hasEnoughResources(reclaimResources, currentResourceUsage)) {
                // Skipping this reclaim as we don't have enough hw resources to reclaim from.
                continue;
            }

            // Check if RM has enough resources available
            bool hasResources = doRMHasEnoughResources(reclaimResources);
            int expectedMatches = matches;
            if (hasResources) {
                // RM says there are enough resources, but the implementation failed because
                // of not having enough resources.
                // RM shouldn't be called to reclaim while there are enough resources available.
                // So this is the case of mismatched resource tracking.
                performedNegativeReclaim = true;
                // Since we are expecting a failed match, accommodate for it.
                ++failedMatches;
            } else {
                // RM says there aren't enough resources, and the implementation failed because
                // of not having enough resources.
                // So, in this case calling reclaim is the right thing to do.
                // and we expect one more successful resource match.
                ++expectedMatches;
            }

            // clientInfos[2] is a higher priority process, so it can reclaim from a
            // lower priority process.
            EXPECT_TRUE(doReclaimResource(clientInfos[2], &reclaimResources));

            // Get the resource tracking metrics
            mService->getResourceTrackingDetails(&events, &matches);
            // Make sure the retrieved match and expected match are the same.
            if (expectedMatches != matches) {
                ALOGE("%s: We expected the resource tracking to match (expected:%d vs actual:%d)"
                      " after this reclaim!", __func__, expectedMatches, matches);
                // Though we weren't expecting this failure, increasing this
                // count to ensure the subsequent check on events == matches doesn't fail.
                ++failedMatches;
            }
            EXPECT_TRUE(expectedMatches == matches);
            lastMatches = matches;

            displayResources("Reclaimed Resources", reclaimResources);
            validateGlobalAndTotalResources(globalResources);

            // Once we have performed negative reclaim and exhausted all system
            // resources, break the loop.
            if (reachedAddResourcesLimit && performedNegativeReclaim) {
                break;
            }

            // Since we have reclaimed from a client of the low priority process,
            // register/add some HW resources for that client.
            int reclaimedClientIndex = 0;
            for (auto& client : lowPriPidClients) {
                if (toTestClient(client)->checkIfReclaimedAndReset()) {
                    if (!addClientWithHwResources(client, clientInfos[reclaimedClientIndex])) {
                        GTEST_SKIP() << "Failed to add HW resources. So, skipping this test";
                        return;
                    }
                    // Now that we have added resources, update the last match count.
                    mService->getResourceTrackingDetails(&events, &matches);
                    lastMatches = matches;
                    break;
                }
                ++reclaimedClientIndex;
            }
        }

        // Make sure all events add up to successful matches + failed matches.
        if (events != matches + failedMatches) {
            // We expect total resource tracking events and matching events to be the same.
            // If we have already tracked failed matches, add them up too.
            ALOGE("%s: Total Resource Events (%d) is different from the "
                  "Matched Resource Events (%d) and tracked Failed Events(%d)",
                  __func__, events, matches, failedMatches);
        }
        EXPECT_TRUE(events == matches + failedMatches);

        // Force resource tracking mismatch while adding resources.
        bool exceededSystemResourceLimit = false;
        mService->getResourceTrackingDetails(&events, &matches);
        int expectedMatches = matches;
        for (size_t clientIndex = 0; loopCount < kMaxAttempts; ++loopCount) {
            const ClientInfoParcel& clientInfo = clientInfos[clientIndex];
            // Gets 5 types of HW resources of random count (50 - 100)
            resourcesToAdd = getHwResources(5, sHwResourceType, 50, 100);
            // Forcibly add, even if it exceedes HW resources
            if (!tryAddingResources(clientInfo, resourcesToAdd, true)) {
                // Resource were added forcibly!
                // This means we have exceeded the HW/System resources limit.
                // And this causes resource mismatch!
                exceededSystemResourceLimit = true;
                expectedMatches = matches;
            } else {
                expectedMatches = matches + 1;
            }

            // Get the resource tracking metrics
            mService->getResourceTrackingDetails(&events, &matches);

            // Make sure the retrieved match and expected match are the same.
            if (expectedMatches != matches) {
                ALOGE("%s: We expected the resource tracking to match (expected:%d vs actual:%d)"
                      " after this reclaim!", __func__, expectedMatches, matches);
            }
            EXPECT_TRUE(expectedMatches == matches);

            if (exceededSystemResourceLimit) {
                break;
            }

            displayResources("Added Resources", resourcesToAdd);
            validateGlobalAndTotalResources(globalResources);
            clientIndex = (clientIndex + 1) % clientInfos.size();
        }
    }

    void testReclaimResourcesFromClientsPendingRemoval_ConcurrentWaits() {
        if (!mNewRM) {
            return;
        }

        std::shared_ptr<IResourceManagerClient> client =
                createTestClient(kTestPid1, kTestUid1);

        std::vector<MediaResourceParcel> resources;
        resources.push_back(createSecureVideoCodecResource(1));
        ClientInfoParcel clientInfo{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(client),
                                     .name = "none"};

        mService->addResource(clientInfo, client, resources);
        mService->markClientForPendingRemoval(clientInfo);

        toTestClient(client)->setShouldBlockInReclaim(true);

        // Thread 1 starts the cleanup and blocks in the mock client
        std::thread thread1([this]() {
            mService->reclaimResourcesFromClientsPendingRemoval(kTestPid1);
        });

        toTestClient(client)->waitForReclaimToBlock();

        // Thread 2 calls concurrently. It should block waiting for Thread 1 to finish.
        bool thread2Finished = false;
        std::mutex testMutex;
        std::condition_variable testCv;

        auto start = std::chrono::steady_clock::now();
        std::thread thread2([this, &thread2Finished, &testMutex, &testCv]() {
            Status status = mService->reclaimResourcesFromClientsPendingRemoval(kTestPid1);
            EXPECT_TRUE(status.isOk());
            {
                std::scoped_lock lock(testMutex);
                thread2Finished = true;
                testCv.notify_all();
            }
        });

        // Wait a short time (e.g. 50ms) and verify Thread 2 has NOT finished yet (it is blocked)
        {
            std::unique_lock<std::mutex> lock(testMutex);
            bool woken = testCv.wait_for(lock, std::chrono::milliseconds(50),
                                         [&thread2Finished] { return thread2Finished; });
            EXPECT_FALSE(woken); // Should NOT have finished yet
        }

        // Now unblock the mock client, allowing Thread 1 (and then Thread 2) to finish
        toTestClient(client)->setShouldBlockInReclaim(false);

        thread1.join();
        thread2.join();

        auto end = std::chrono::steady_clock::now();
        auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();

        // The total time should be small after unblocking (well below the 200ms timeout)
        EXPECT_LT(duration, 150);
        EXPECT_TRUE(toTestClient(client)->checkIfReclaimedAndReset());
    }

    void testReclaimResourcesFromClientsPendingRemoval_Timeout() {
        if (!mNewRM) {
            return;
        }

        std::shared_ptr<IResourceManagerClient> client =
                createTestClient(kTestPid1, kTestUid1);

        std::vector<MediaResourceParcel> resources;
        resources.push_back(createSecureVideoCodecResource(1));
        ClientInfoParcel clientInfo{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(client),
                                     .name = "none"};

        mService->addResource(clientInfo, client, resources);
        mService->markClientForPendingRemoval(clientInfo);

        toTestClient(client)->setShouldBlockInReclaim(true);

        // Thread 1 starts the cleanup and blocks in the mock client
        std::thread thread1([this]() {
            mService->reclaimResourcesFromClientsPendingRemoval(kTestPid1);
        });

        toTestClient(client)->waitForReclaimToBlock();

        // Main thread calls concurrently. Since Thread 1 remains blocked,
        // this call must time out after 200ms and return WOULD_BLOCK.
        auto start = std::chrono::steady_clock::now();
        Status status = mService->reclaimResourcesFromClientsPendingRemoval(kTestPid1);
        auto end = std::chrono::steady_clock::now();
        auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();

        // Verify it timed out and returned WOULD_BLOCK
        EXPECT_FALSE(status.isOk());
        EXPECT_EQ(status.getStatus(), WOULD_BLOCK);
        // It should have blocked for at least the 200ms timeout
        EXPECT_GE(duration, 200);
        EXPECT_LT(duration, 300); // Allow some scheduling overhead

        // Teardown: unblock mock client and join Thread 1
        toTestClient(client)->setShouldBlockInReclaim(false);
        thread1.join();

        EXPECT_TRUE(toTestClient(client)->checkIfReclaimedAndReset());
    }

    void testReclaimResourcesFromClientsPendingRemoval_MixedTimeoutAndSuccess() {
        if (!mNewRM) {
            return;
        }

        std::shared_ptr<IResourceManagerClient> client =
                createTestClient(kTestPid1, kTestUid1);

        std::vector<MediaResourceParcel> resources;
        resources.push_back(createSecureVideoCodecResource(1));
        ClientInfoParcel clientInfo{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(client),
                                     .name = "none"};

        mService->addResource(clientInfo, client, resources);
        mService->markClientForPendingRemoval(clientInfo);

        // Set the mock client to block for exactly 350ms (longer than the 200ms timeout)
        toTestClient(client)->setBlockDurationInReclaim(350);

        // Thread 1 starts the cleanup and blocks in the mock client for 350ms
        std::thread thread1([this]() {
            mService->reclaimResourcesFromClientsPendingRemoval(kTestPid1);
        });

        toTestClient(client)->waitForReclaimToBlock();

        // Thread 2 calls concurrently at ~0ms. Since Thread 1 blocks for 350ms,
        // Thread 2 must time out after 200ms and return WOULD_BLOCK.
        bool thread2Finished = false;
        std::mutex testMutex;
        std::condition_variable testCv;

        std::thread thread2([this, &thread2Finished, &testMutex, &testCv]() {
            auto start2 = std::chrono::steady_clock::now();
            Status status = mService->reclaimResourcesFromClientsPendingRemoval(kTestPid1);
            auto end2 = std::chrono::steady_clock::now();
            auto duration2 = std::chrono::duration_cast<std::chrono::milliseconds>(
                    end2 - start2).count();

            EXPECT_FALSE(status.isOk());
            EXPECT_EQ(status.getStatus(), WOULD_BLOCK);
            // Thread 2 must have blocked for at least the 200ms timeout
            EXPECT_GE(duration2, 200);
            EXPECT_LT(duration2, 300);

            {
                std::scoped_lock lock(testMutex);
                thread2Finished = true;
                testCv.notify_all();
            }
        });

        // Thread 3 calls concurrently after 250ms.
        // At 250ms, Thread 1 has 100ms left. Thread 3 will block.
        // Thread 1 finishes at 350ms, which is 100ms after Thread 3 called.
        // Since 100ms < 200ms (timeout), Thread 3 should NOT timeout. It should wake up
        // and return Status::ok() at 350ms.
        bool thread3Finished = false;
        std::thread thread3([this, &thread3Finished, &testMutex, &testCv]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
            auto start3 = std::chrono::steady_clock::now();
            Status status = mService->reclaimResourcesFromClientsPendingRemoval(kTestPid1);
            auto end3 = std::chrono::steady_clock::now();
            auto duration3 = std::chrono::duration_cast<std::chrono::milliseconds>(
                    end3 - start3).count();

            EXPECT_TRUE(status.isOk());
            // Thread 3 should have waited for the remaining ~100ms and finished quickly
            EXPECT_LT(duration3, 150);
            {
                std::scoped_lock lock(testMutex);
                thread3Finished = true;
                testCv.notify_all();
            }
        });

        thread1.join();
        thread2.join();
        thread3.join();

        EXPECT_TRUE(toTestClient(client)->checkIfReclaimedAndReset());
    }

    void testSetClientHandle() {
        if (!mNewRM) {
            return;
        }

        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};

        sp<IBinder> dummyHandle = new BBinder();
        ::ndk::SpAIBinder ndkHandle(AIBinder_fromPlatformBinder(dummyHandle));

        sp<TestProcessInfo> processInfo = sp<TestProcessInfo>::make();
        ResourceTracker tracker(nullptr, processInfo);

        tracker.addResource(client1Info, mTestClient1, resources1);

        const PidResourceInfosMap &map = tracker.getResourceMap();
        const auto& mapIndex1 = map.find(kTestPid1);
        const ResourceInfos &infos1 = mapIndex1->second;
        EXPECT_EQ(nullptr, infos1.at(getId(mTestClient1)).clientHandle);

        EXPECT_TRUE(tracker.setClientHandle(client1Info, ndkHandle));
        EXPECT_EQ(ndkHandle, infos1.at(getId(mTestClient1)).clientHandle);
    }

    void testGetClientInfoAndHandles() {
        if (!mNewRM) {
            return;
        }

        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};

        sp<IBinder> dummyHandle = new BBinder();
        ::ndk::SpAIBinder ndkHandle(AIBinder_fromPlatformBinder(dummyHandle));

        sp<TestProcessInfo> processInfo = sp<TestProcessInfo>::make();
        ResourceTracker tracker(nullptr, processInfo);

        std::vector<std::pair<ClientInfo, ::ndk::SpAIBinder>> clients;
        EXPECT_FALSE(tracker.getClientInfoAndHandles(kTestPid1, clients));

        tracker.addResource(client1Info, mTestClient1, resources1);
        tracker.setClientHandle(client1Info, ndkHandle);

        EXPECT_TRUE(tracker.getClientInfoAndHandles(kTestPid1, clients));
        ASSERT_EQ(1u, clients.size());
        EXPECT_EQ(kTestPid1, clients[0].first.mPid);
        EXPECT_EQ(kTestUid1, clients[0].first.mUid);
        EXPECT_EQ(getId(mTestClient1), clients[0].first.mClientId);
        EXPECT_EQ(ndkHandle, clients[0].second);
    }

    void testPidAndUidTrustValidation() {
        pid_t callingPid = IPCThreadState::self()->getCallingPid();
        uid_t callingUid = IPCThreadState::self()->getCallingUid();

        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(MediaResource(MediaResource::Type::kSecureCodec, 1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};

        // ====================================================================
        // Case 1: Trusted PID and UID (Default)
        // ====================================================================
        {
            // 1.1 addResource with trusted (pid, uid)
            mService->addResource(client1Info, mTestClient1, resources1);

            const PidResourceInfosMap& map = mService->getResourceMap();
            // Client should be registered under kTestPid1
            auto it = map.find(kTestPid1);
            ASSERT_NE(it, map.end());
            const ResourceInfos& infos = it->second;
            auto clientIt = infos.find(getId(mTestClient1));
            ASSERT_NE(clientIt, infos.end());
            EXPECT_EQ(kTestUid1, clientIt->second.uid);

            // 1.2 updateResource with trusted pid (New RM)
            if (mNewRM) {
                std::vector<MediaResourceParcel> updatedResources;
                updatedResources.push_back(MediaResource(MediaResource::Type::kSecureCodec, 2));
                mService->updateResource(client1Info, updatedResources);

                const PidResourceInfosMap& newMap = mService->getResourceMap();
                auto newIt = newMap.find(kTestPid1);
                ASSERT_NE(newIt, newMap.end());
                auto updatedClientIt = newIt->second.find(getId(mTestClient1));
                ASSERT_NE(updatedClientIt, newIt->second.end());
                expectEqResourceInfo(updatedClientIt->second, kTestUid1, mTestClient1,
                                     updatedResources);
            }

            // 1.3 updateClientImportance with trusted pid (New RM)
            if (mNewRM) {
                client1Info.importance = kLowestCodecImportance;
                aidl::android::media::ClientConfigParcel clientConfig{
                    .clientInfo = client1Info,
                };
                mService->notifyClientConfigChanged(clientConfig);

                const PidResourceInfosMap& newMap = mService->getResourceMap();
                auto newIt = newMap.find(kTestPid1);
                ASSERT_NE(newIt, newMap.end());
                auto updatedClientIt = newIt->second.find(getId(mTestClient1));
                ASSERT_NE(updatedClientIt, newIt->second.end());
                EXPECT_EQ(kLowestCodecImportance, updatedClientIt->second.importance);
            }

            // Clean up trusted client
            mService->removeClient(client1Info);
        }

        // ====================================================================
        // Case 2: Untrusted PID and UID
        // ====================================================================
        {
            mProcessInfo->setPidUidUntrusted(kTestPid1, kTestUid1);
            mProcessInfo->setPidUntrusted(kTestPid1);
            client1Info.importance = 0;

            // 2.1 addResource with untrusted (pid, uid)
            mService->addResource(client1Info, mTestClient1, resources1);

            const PidResourceInfosMap& map = mService->getResourceMap();
            // kTestPid1 should NOT contain any clients
            auto untrustedIt = map.find(kTestPid1);
            EXPECT_TRUE(untrustedIt == map.end() || untrustedIt->second.empty());
            // Instead, client should be registered under callingPid
            auto it = map.find(callingPid);
            ASSERT_NE(it, map.end());
            const ResourceInfos& infos = it->second;
            auto clientIt = infos.find(getId(mTestClient1));
            ASSERT_NE(clientIt, infos.end());
            EXPECT_EQ(callingUid, clientIt->second.uid);

            // 2.2 updateResource with untrusted pid (New RM)
            if (mNewRM) {
                std::vector<MediaResourceParcel> updatedResources;
                updatedResources.push_back(MediaResource(MediaResource::Type::kSecureCodec, 2));
                mService->updateResource(client1Info, updatedResources);

                const PidResourceInfosMap& newMap = mService->getResourceMap();
                auto newIt = newMap.find(callingPid);
                ASSERT_NE(newIt, newMap.end());
                auto updatedClientIt = newIt->second.find(getId(mTestClient1));
                ASSERT_NE(updatedClientIt, newIt->second.end());
                expectEqResourceInfo(updatedClientIt->second, callingUid, mTestClient1,
                                     updatedResources);
            }

            // 2.3 updateClientImportance with untrusted pid (New RM)
            if (mNewRM) {
                client1Info.importance = kLowestCodecImportance;
                aidl::android::media::ClientConfigParcel clientConfig{
                    .clientInfo = client1Info,
                };
                mService->notifyClientConfigChanged(clientConfig);

                const PidResourceInfosMap& newMap = mService->getResourceMap();
                auto newIt = newMap.find(callingPid);
                ASSERT_NE(newIt, newMap.end());
                auto updatedClientIt = newIt->second.find(getId(mTestClient1));
                ASSERT_NE(updatedClientIt, newIt->second.end());
                EXPECT_EQ(kLowestCodecImportance, updatedClientIt->second.importance);
            }

            // Clean up untrusted client (stored under callingPid)
            ClientInfoParcel cleanupInfo = client1Info;
            cleanupInfo.pid = callingPid;
            cleanupInfo.uid = callingUid;
            mService->removeClient(cleanupInfo);
        }
    }

    void testOnProcessFrozen() {
        // kTestPid1 mTestClient1
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(createSecureVideoCodecResource(1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);

        // Set a mock client handle.
        std::shared_ptr<MockComponent> mockComponent = ::ndk::SharedRefBase::make<MockComponent>();
        ::ndk::SpAIBinder ndkHandle = mockComponent->asBinder();
        mService->setClientHandle(client1Info, ndkHandle);

        // Notify that the process is frozen.
        mService->onProcessFrozen(kTestPid1, kTestUid1);

        // Wait for HAL release.
        if (mNewRM) {
            bool released = false;
            for (int i = 0; i < 500; ++i) {
                if (mockComponent->isReleased()) {
                    released = true;
                    break;
                }
                usleep(10000); // 10ms
            }
            EXPECT_TRUE(released);
            // It should NOT be removed from the map yet.
            const PidResourceInfosMap &map = mService->getResourceMap();
            EXPECT_NE(map.find(kTestPid1), map.end());
        } else {
            usleep(50000); // 50ms
            EXPECT_FALSE(mockComponent->isReleased());
            const PidResourceInfosMap &map = mService->getResourceMap();
            EXPECT_NE(map.find(kTestPid1), map.end());
        }

        // Clean up
        mService->removeClient(client1Info);
    }

    void testOnProcessUnfrozen() {
        // kTestPid1 mTestClient1
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(createSecureVideoCodecResource(1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);

        // Set a mock client handle.
        std::shared_ptr<MockComponent> mockComponent = ::ndk::SharedRefBase::make<MockComponent>();
        ::ndk::SpAIBinder ndkHandle = mockComponent->asBinder();
        mService->setClientHandle(client1Info, ndkHandle);

        // Notify that the process is frozen.
        mService->onProcessFrozen(kTestPid1, kTestUid1);

        // Wait for HAL release and marking for pending removal.
        if (mNewRM) {
            bool released = false;
            for (int i = 0; i < 500; ++i) {
                if (mockComponent->isReleased()) {
                    released = true;
                    break;
                }
                usleep(10000); // 10ms
            }
            EXPECT_TRUE(released);
            // It should NOT be removed from the map yet.
            const PidResourceInfosMap &map = mService->getResourceMap();
            EXPECT_NE(map.find(kTestPid1), map.end());
        }

        // Notify that the process is unfrozen.
        mService->onProcessUnfrozen(kTestPid1, kTestUid1);

        // Wait for reclamation.
        if (mNewRM) {
            bool removed = false;
            for (int i = 0; i < 100; ++i) {
                const PidResourceInfosMap &map = mService->getResourceMap();
                if (map.find(kTestPid1) == map.end()) {
                    removed = true;
                    break;
                }
                usleep(10000); // 10ms
            }
            EXPECT_TRUE(removed);
            EXPECT_TRUE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
        } else {
            usleep(50000); // 50ms
            const PidResourceInfosMap &map = mService->getResourceMap();
            EXPECT_NE(map.find(kTestPid1), map.end());
            EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
        }
    }

    void testOnProcessFrozen_debounce() {
        if (!mNewRM) {
            GTEST_SKIP() << "Skipping the test as this is applicable only for the New RM";
            return;
        }

        // kTestPid1 mTestClient1
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(createSecureVideoCodecResource(1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);

        // Set a mock client handle.
        std::shared_ptr<MockComponent> mockComponent = ::ndk::SharedRefBase::make<MockComponent>();
        ::ndk::SpAIBinder ndkHandle = mockComponent->asBinder();
        mService->setClientHandle(client1Info, ndkHandle);

        // Notify that the process is frozen.
        mService->onProcessFrozen(kTestPid1, kTestUid1);

        // Verify that the component is NOT released immediately (e.g., at 500ms)
        usleep(500000); // 500ms
        EXPECT_FALSE(mockComponent->isReleased());

        // Verify that the component IS released after 1.2 seconds
        bool released = false;
        for (int i = 0; i < 450; ++i) {
            if (mockComponent->isReleased()) {
                released = true;
                break;
            }
            usleep(10000); // 10ms (total remaining wait ~4.5s, enough for 1s threshold)
        }
        EXPECT_TRUE(released);
    }

    void testOnProcessFrozen_cancel() {
        if (!mNewRM) {
            GTEST_SKIP() << "Skipping the test as this is applicable only for the New RM";
            return;
        }

        // kTestPid1 mTestClient1
        std::vector<MediaResourceParcel> resources1;
        resources1.push_back(createSecureVideoCodecResource(1));
        ClientInfoParcel client1Info{.pid = static_cast<int32_t>(kTestPid1),
                                     .uid = static_cast<int32_t>(kTestUid1),
                                     .id = getId(mTestClient1),
                                     .name = "none"};
        mService->addResource(client1Info, mTestClient1, resources1);

        // Set a mock client handle.
        std::shared_ptr<MockComponent> mockComponent = ::ndk::SharedRefBase::make<MockComponent>();
        ::ndk::SpAIBinder ndkHandle = mockComponent->asBinder();
        mService->setClientHandle(client1Info, ndkHandle);

        // Notify that the process is frozen.
        mService->onProcessFrozen(kTestPid1, kTestUid1);

        // Wait a bit (e.g., 200ms) and then notify that the process is unfrozen (cancels freeze).
        usleep(200000); // 200ms
        mService->onProcessUnfrozen(kTestPid1, kTestUid1);

        // Wait another 1.2 seconds.
        usleep(1200000); // 1.2 seconds

        // Verify that the component was NEVER released.
        EXPECT_FALSE(mockComponent->isReleased());

        // Verify that it is still in the map (not reclaimed).
        const PidResourceInfosMap &map = mService->getResourceMap();
        EXPECT_NE(map.find(kTestPid1), map.end());
        EXPECT_FALSE(toTestClient(mTestClient1)->checkIfReclaimedAndReset());
    }
    void testBinderDeath() {
        // Add a resource for a client
        std::vector<MediaResourceParcel> resources;
        resources.push_back(createNonSecureVideoCodecResource());
        ClientInfoParcel clientInfo{
                .pid = static_cast<int32_t>(kTestPid1),
                .uid = static_cast<int32_t>(kTestUid1),
                .id = getId(mTestClient1),
                .name = "none"};
        mService->addResource(clientInfo, mTestClient1, resources);

        // Verify that the resource is added and extract death notifier
        std::shared_ptr<ClientLifecycleNotifier> deathNotifier = nullptr;
        {
            const PidResourceInfosMap &map = mService->getResourceMap();
            auto it = map.find(kTestPid1);
            ASSERT_NE(map.end(), it);
            const auto &infos = it->second;
            auto it2 = infos.find(getId(mTestClient1));
            ASSERT_NE(infos.end(), it2);
            deathNotifier = it2->second.deathNotifier;
        }
        ASSERT_NE(nullptr, deathNotifier);

        // Simulate binder death by calling binderDied directly
        deathNotifier->onBinderDied();

        // Verify that the resource is removed
        {
            const PidResourceInfosMap &map = mService->getResourceMap();
            auto it = map.find(kTestPid1);
            if (it != map.end()) {
                const auto &infos = it->second;
                EXPECT_EQ(infos.end(), infos.find(getId(mTestClient1)));
            }
        }
    }

    void testReclaimPoliciesIdenticalPriority() {
        if (!mNewRM) {
            return;
        }

        mService->setReclaimPolicy(true /*process priority*/, true /*codec importance*/);

        mService->overrideProcessInfo(mTestClient1, 101, 0, 20);
        mService->overrideProcessInfo(mTestClient2, 102, 0, 20);
        mService->overrideProcessInfo(mTestClient3, 103, 0, 10);

        std::shared_ptr<IResourceManagerClient> clientA1 = createTestClient(101, kTestUid1, 10);
        std::shared_ptr<IResourceManagerClient> clientB1 = createTestClient(102, kTestUid2, 50);
        std::shared_ptr<IResourceManagerClient> clientC = createTestClient(103, kTestUid2, 0);

        std::vector<ClientInfoParcel> clientInfos;
        addNonSecureVideoCodecResource(clientA1, clientInfos);
        addNonSecureVideoCodecResource(clientB1, clientInfos);

        ClientInfoParcel requesterInfo{.pid = 103,
                                       .uid = static_cast<int32_t>(kTestUid2),
                                       .id = getId(clientC),
                                       .name = "none",
                                       .importance = 0};

        EXPECT_TRUE(doReclaimResource(requesterInfo));

        EXPECT_TRUE(toTestClient(clientA1)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(clientB1)->checkIfReclaimedAndReset());

        mService->removeProcessInfoOverride(101);
        mService->removeProcessInfoOverride(102);
        mService->removeProcessInfoOverride(103);
    }

    void testReclaimPoliciesBoundaryValues() {
        if (!mNewRM) {
            return;
        }

        std::shared_ptr<IResourceManagerClient> clientNegImp =
                createTestClient(kLowPriorityPid, kTestUid1, -10);
        std::vector<ClientInfoParcel> clientInfos;
        addNonSecureVideoCodecResource(clientNegImp, clientInfos);

        {
            const auto& resourceMap = mService->getResourceMap();
            auto it = resourceMap.find(kLowPriorityPid);
            ASSERT_NE(resourceMap.end(), it);
            const auto& infos = it->second;
            auto it2 = infos.find(getId(clientNegImp));
            ASSERT_NE(infos.end(), it2);
            EXPECT_EQ(0, it2->second.importance);
        }

        std::shared_ptr<IResourceManagerClient> clientLargeImp =
                createTestClient(kLowPriorityPid, kTestUid1, 10000);
        clientInfos.clear();
        addNonSecureVideoCodecResource(clientLargeImp, clientInfos);

        {
            const auto& resourceMap = mService->getResourceMap();
            auto it = resourceMap.find(kLowPriorityPid);
            ASSERT_NE(resourceMap.end(), it);
            const auto& infos = it->second;
            auto it2 = infos.find(getId(clientLargeImp));
            ASSERT_NE(infos.end(), it2);
            EXPECT_EQ(10000, it2->second.importance);
        }
        // CLEAN UP clients from importance tests to avoid interference with priority tests
        ClientInfoParcel clientNegImpInfo{
                .pid = kLowPriorityPid,
                .uid = static_cast<int32_t>(kTestUid1),
                .id = getId(clientNegImp),
                .name = "none"};
        mService->removeClient(clientNegImpInfo);

        ClientInfoParcel clientLargeImpInfo{
                .pid = kLowPriorityPid,
                .uid = static_cast<int32_t>(kTestUid1),
                .id = getId(clientLargeImp),
                .name = "none"};
        mService->removeClient(clientLargeImpInfo);

        // Now start priority boundary tests
        mService->overrideProcessInfo(mTestClient1, 101, 0, -1000);
        mService->overrideProcessInfo(mTestClient2, 102, 0, 100);
        mService->overrideProcessInfo(mTestClient3, 103, 0, 0);

        std::shared_ptr<IResourceManagerClient> clientA = createTestClient(101, kTestUid1, 0);
        std::shared_ptr<IResourceManagerClient> clientB = createTestClient(102, kTestUid2, 0);
        std::shared_ptr<IResourceManagerClient> clientC = createTestClient(103, kTestUid2, 0);

        clientInfos.clear();
        addNonSecureVideoCodecResource(clientA, clientInfos);

        ClientInfoParcel requesterInfo{.pid = 103,
                                       .uid = static_cast<int32_t>(kTestUid2),
                                       .id = getId(clientC),
                                       .name = "none",
                                       .importance = 0};

        mService->setReclaimPolicy(true /*process priority*/, false /*codec importance*/);
        EXPECT_FALSE(doReclaimResource(requesterInfo));
        EXPECT_FALSE(toTestClient(clientA)->checkIfReclaimedAndReset());

        clientInfos.clear();
        addNonSecureVideoCodecResource(clientB, clientInfos);
        EXPECT_TRUE(doReclaimResource(requesterInfo));
        EXPECT_TRUE(toTestClient(clientB)->checkIfReclaimedAndReset());

        // Clean up remaining clients
        ClientInfoParcel clientAInfo{
                .pid = 101,
                .uid = static_cast<int32_t>(kTestUid1),
                .id = getId(clientA),
                .name = "none"};
        mService->removeClient(clientAInfo);

        mService->removeProcessInfoOverride(101);
        mService->removeProcessInfoOverride(102);
        mService->removeProcessInfoOverride(103);
    }

    void testReclaimPoliciesIdenticalSizeDifferentImportance() {
        if (!mNewRM) {
            return;
        }

        mService->setReclaimPolicy(false /*process priority*/, true /*codec importance*/);

        // Same PID, different importances.
        // Created in order of increasing address (likely) to ensure
        // evaluation order: High -> Low -> Mid.
        std::shared_ptr<IResourceManagerClient> clientHigh =
                createTestClient(kTestPid1, kTestUid1, 10); // More important
        std::shared_ptr<IResourceManagerClient> clientLow =
                createTestClient(kTestPid1, kTestUid1, 50);  // Least important (target)
        std::shared_ptr<IResourceManagerClient> clientMid =
                createTestClient(kTestPid1, kTestUid1, 30);  // Mid importance
        std::shared_ptr<IResourceManagerClient> requester =
                createTestClient(kTestPid1, kTestUid1, 0);   // Most important (requester)

        std::vector<ClientInfoParcel> clientInfos;
        addNonSecureVideoCodecResource(clientHigh, clientInfos);
        addNonSecureVideoCodecResource(clientLow, clientInfos);
        addNonSecureVideoCodecResource(clientMid, clientInfos);

        ClientInfoParcel requesterInfo{.pid = kTestPid1,
                                       .uid = static_cast<int32_t>(kTestUid1),
                                       .id = getId(requester),
                                       .name = "none",
                                       .importance = 0};

        EXPECT_TRUE(doReclaimResource(requesterInfo));

        // With correct tie-breaking, clientLow (50) MUST be reclaimed, others MUST NOT.
        EXPECT_FALSE(toTestClient(clientHigh)->checkIfReclaimedAndReset());
        EXPECT_TRUE(toTestClient(clientLow)->checkIfReclaimedAndReset());
        EXPECT_FALSE(toTestClient(clientMid)->checkIfReclaimedAndReset());

        // Clean up
        mService->removeClient(requesterInfo);
        ClientInfoParcel clientMidInfo{.pid = kTestPid1,
                                       .uid = static_cast<int32_t>(kTestUid1),
                                       .id = getId(clientMid),
                                       .name = "none"};
        mService->removeClient(clientMidInfo);
    }
};
class ResourceManagerServiceNewTest : public ResourceManagerServiceTest {
public:
    ResourceManagerServiceNewTest(bool newRM = true) : ResourceManagerServiceTest(newRM) {}
};

TEST_F(ResourceManagerServiceTest, config) {
    testConfig();
}

TEST_F(ResourceManagerServiceTest, addResource) {
    addResource();
}

TEST_F(ResourceManagerServiceTest, combineResource) {
    testCombineResource();
}

TEST_F(ResourceManagerServiceTest, combineResourceNegative) {
    testCombineResourceWithNegativeValues();
}

TEST_F(ResourceManagerServiceTest, removeResource) {
    testRemoveResource();
}

TEST_F(ResourceManagerServiceTest, removeClient) {
    testRemoveClient();
}

TEST_F(ResourceManagerServiceTest, selfReclaimResource) {
    testSelfReclaimResourceSecure();
}

TEST_F(ResourceManagerServiceTest, reclaimResource) {
    testReclaimResourceSecure();
    testReclaimResourceNonSecure();
}

TEST_F(ResourceManagerServiceTest, getAllClients_l) {
    testGetAllClients();
}

TEST_F(ResourceManagerServiceTest, getLowestPriorityBiggestClient_l) {
    testGetLowestPriorityBiggestClient();
}

TEST_F(ResourceManagerServiceTest, getLowestPriorityPid_l) {
    testGetLowestPriorityPid();
}

TEST_F(ResourceManagerServiceTest, isCallingPriorityHigher_l) {
    testIsCallingPriorityHigher();
}

TEST_F(ResourceManagerServiceTest, batteryStats) {
    testBatteryStats();
}

TEST_F(ResourceManagerServiceTest, cpusetBoost) {
    testCpusetBoost();
}

TEST_F(ResourceManagerServiceTest, overridePid) {
    testOverridePid();
}

TEST_F(ResourceManagerServiceTest, markClientForPendingRemoval) {
    testMarkClientForPendingRemoval();
}

TEST_F(ResourceManagerServiceTest, reclaimResources_withVideoCodec_reclaimsOnlyVideoCodec) {
    testReclaimResources_withVideoCodec_reclaimsOnlyVideoCodec();
}

TEST_F(ResourceManagerServiceTest, reclaimResources_withAudioCodec_reclaimsOnlyAudioCodec) {
    testReclaimResources_withAudioCodec_reclaimsOnlyAudioCodec();
}

TEST_F(ResourceManagerServiceTest, reclaimResources_withImageCodec_reclaimsOnlyImageCodec) {
    testReclaimResources_withImageCodec_reclaimsOnlyImageCodec();
}

TEST_F(ResourceManagerServiceTest, reclaimResources_whenPartialResourceMatch_reclaims) {
    testReclaimResources_whenPartialResourceMatch_reclaims();
}

TEST_F(ResourceManagerServiceTest,
        reclaimResourcesFromMarkedClients_removesBiggestMarkedClientForSomeResources) {
    testReclaimResourcesFromMarkedClients_removesBiggestMarkedClientForSomeResources();
}

TEST_F(ResourceManagerServiceTest, concurrentCodecs) {
    testConcurrentCodecs();
}

TEST_F(ResourceManagerServiceTest, setClientHandle) {
    testSetClientHandle();
}

TEST_F(ResourceManagerServiceTest, getClientInfoAndHandles) {
    testGetClientInfoAndHandles();
}

TEST_F(ResourceManagerServiceTest, onProcessFrozen) {
    testOnProcessFrozen();
}

TEST_F(ResourceManagerServiceTest, onProcessUnfrozen) {
    testOnProcessUnfrozen();
}
TEST_F(ResourceManagerServiceTest, binderDeath) {
    testBinderDeath();
}
TEST_F(ResourceManagerServiceTest, pidAndUidTrustValidation) {
    testPidAndUidTrustValidation();
}

TEST_F(ResourceManagerServiceTest, reclaimPoliciesIdenticalPriority) {
    testReclaimPoliciesIdenticalPriority();
}

TEST_F(ResourceManagerServiceTest, reclaimPoliciesBoundaryValues) {
    testReclaimPoliciesBoundaryValues();
}

TEST_F(ResourceManagerServiceTest, reclaimPoliciesIdenticalSizeDifferentImportance) {
    testReclaimPoliciesIdenticalSizeDifferentImportance();
}

/////// test cases for ResourceManagerServiceNew ////
TEST_F(ResourceManagerServiceNewTest, config) {
    testConfig();
}

TEST_F(ResourceManagerServiceNewTest, addResource) {
    addResource();
}

TEST_F(ResourceManagerServiceNewTest, combineResource) {
    testCombineResource();
}

TEST_F(ResourceManagerServiceNewTest, combineResourceNegative) {
    testCombineResourceWithNegativeValues();
}

TEST_F(ResourceManagerServiceNewTest, removeResource) {
    testRemoveResource();
}

TEST_F(ResourceManagerServiceNewTest, removeClient) {
    testRemoveClient();
}

TEST_F(ResourceManagerServiceNewTest, selfReclaimResource) {
    testSelfReclaimResourceSecure();
}

TEST_F(ResourceManagerServiceNewTest, reclaimResource) {
    testReclaimResourceSecure();
    testReclaimResourceNonSecure();
}

TEST_F(ResourceManagerServiceNewTest, getAllClients_l) {
    testGetAllClients();
}

TEST_F(ResourceManagerServiceNewTest, getLowestPriorityBiggestClient_l) {
    testGetLowestPriorityBiggestClient();
}

TEST_F(ResourceManagerServiceNewTest, getLowestPriorityPid_l) {
    testGetLowestPriorityPid();
}

TEST_F(ResourceManagerServiceNewTest, isCallingPriorityHigher_l) {
    testIsCallingPriorityHigher();
}

TEST_F(ResourceManagerServiceNewTest, batteryStats) {
    testBatteryStats();
}

TEST_F(ResourceManagerServiceNewTest, cpusetBoost) {
    testCpusetBoost();
}

TEST_F(ResourceManagerServiceNewTest, overridePid) {
    testOverridePid();
}

TEST_F(ResourceManagerServiceNewTest, markClientForPendingRemoval) {
    testMarkClientForPendingRemoval();
}

TEST_F(ResourceManagerServiceNewTest, reclaimResources_withVideoCodec_reclaimsOnlyVideoCodec) {
    testReclaimResources_withVideoCodec_reclaimsOnlyVideoCodec();
}

TEST_F(ResourceManagerServiceNewTest, reclaimResources_withAudioCodec_reclaimsOnlyAudioCodec) {
    testReclaimResources_withAudioCodec_reclaimsOnlyAudioCodec();
}

TEST_F(ResourceManagerServiceNewTest, reclaimResources_withImageCodec_reclaimsOnlyImageCodec) {
    testReclaimResources_withImageCodec_reclaimsOnlyImageCodec();
}

TEST_F(ResourceManagerServiceNewTest, reclaimResources_whenPartialResourceMatch_reclaims) {
    testReclaimResources_whenPartialResourceMatch_reclaims();
}

TEST_F(ResourceManagerServiceNewTest,
        reclaimResourcesFromMarkedClients_removesBiggestMarkedClientForSomeResources) {
    testReclaimResourcesFromMarkedClients_removesBiggestMarkedClientForSomeResources();
}

TEST_F(ResourceManagerServiceNewTest, concurrentCodecs) {
    testConcurrentCodecs();
}

TEST_F(ResourceManagerServiceNewTest, reclaimPolicies) {
    testReclaimPolicies();
}

TEST_F(ResourceManagerServiceNewTest, resourceUsage) {
    testResourceUsage();
}

TEST_F(ResourceManagerServiceNewTest, resourceAvailability) {
    testTrackAvailableResources();
}

TEST_F(ResourceManagerServiceNewTest, reclaimResourcesFromClientsPendingRemovalConcurrentWaits) {
    if (!android::media::codec::reclaim_resources_pending_removal_coalesce_fix()) {
        GTEST_SKIP() << "Skipping the test " << __func__
                     << " as reclaim_resources_pending_removal_coalesce_fix is disabled";
    }
    testReclaimResourcesFromClientsPendingRemoval_ConcurrentWaits();
}

TEST_F(ResourceManagerServiceNewTest, reclaimResourcesFromClientsPendingRemovalTimeout) {
    if (!android::media::codec::reclaim_resources_pending_removal_coalesce_fix()) {
        GTEST_SKIP() << "Skipping the test " << __func__
                     << " as reclaim_resources_pending_removal_coalesce_fix is disabled";
    }
    testReclaimResourcesFromClientsPendingRemoval_Timeout();
}

TEST_F(ResourceManagerServiceNewTest, reclaimResourcesFromClientsPendingRemovalMixed) {
    if (!android::media::codec::reclaim_resources_pending_removal_coalesce_fix()) {
        GTEST_SKIP() << "Skipping the test " << __func__
                     << " as reclaim_resources_pending_removal_coalesce_fix is disabled";
    }
    testReclaimResourcesFromClientsPendingRemoval_MixedTimeoutAndSuccess();
}

TEST_F(ResourceManagerServiceNewTest, onProcessFrozen) {
    if (!android::media::codec::reclaim_resources_on_process_frozen()) {
        GTEST_SKIP() << "Skipping the test " << __func__
                     << " as reclaim_resources_on_process_frozen isn't defined";
    }
    testOnProcessFrozen();
}

TEST_F(ResourceManagerServiceNewTest, onProcessUnfrozen) {
    if (!android::media::codec::reclaim_resources_on_process_frozen()) {
        GTEST_SKIP() << "Skipping the test " << __func__
                     << " as reclaim_resources_on_process_frozen isn't defined";
    }
    testOnProcessUnfrozen();
}

TEST_F(ResourceManagerServiceNewTest, onProcessFrozen_debounce) {
    if (!android::media::codec::reclaim_resources_on_process_frozen()) {
        GTEST_SKIP() << "Skipping the test " << __func__
                     << " as reclaim_resources_on_process_frozen isn't defined";
    }
    testOnProcessFrozen_debounce();
}

TEST_F(ResourceManagerServiceNewTest, onProcessFrozen_cancel) {
    if (!android::media::codec::reclaim_resources_on_process_frozen()) {
        GTEST_SKIP() << "Skipping the test " << __func__
                     << " as reclaim_resources_on_process_frozen isn't defined";
    }
    testOnProcessFrozen_cancel();
}

TEST_F(ResourceManagerServiceNewTest, setClientHandle) {
    testSetClientHandle();
}

TEST_F(ResourceManagerServiceNewTest, getClientInfoAndHandles) {
    testGetClientInfoAndHandles();
}

TEST_F(ResourceManagerServiceNewTest, pidAndUidTrustValidation) {
    testPidAndUidTrustValidation();
}

TEST_F(ResourceManagerServiceNewTest, binderDeath) {
    testBinderDeath();
}

TEST_F(ResourceManagerServiceNewTest, reclaimPoliciesIdenticalPriority) {
    testReclaimPoliciesIdenticalPriority();
}

TEST_F(ResourceManagerServiceNewTest, reclaimPoliciesBoundaryValues) {
    testReclaimPoliciesBoundaryValues();
}

TEST_F(ResourceManagerServiceNewTest, reclaimPoliciesIdenticalSizeDifferentImportance) {
    testReclaimPoliciesIdenticalSizeDifferentImportance();
}

} // namespace android
