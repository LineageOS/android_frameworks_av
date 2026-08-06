/*
 * Copyright 2026 The Android Open Source Project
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

#define LOG_TAG "ResourceManagerMetrics_test"
#include <utils/Log.h>

#include <gtest/gtest.h>
#include <android/binder_process.h>
#include "ResourceManagerMetrics.h"
#include "UidObserver.h"
#include "ResourceManagerServiceTestUtils.h"

namespace android {

class ResourceManagerMetricsTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        sTestSm = new TestServiceManager();
        setDefaultServiceManager(sTestSm);
    }

    static void TearDownTestSuite() {
        sTestSm.clear();
    }

    void SetUp() override {
        ABinderProcess_startThreadPool();

        mMockAm = new MockActivityManager();
        TestServiceManager::setMockAm(mMockAm);

        mMockProcessInfo = new TestProcessInfo();
        mMetrics = std::make_unique<ResourceManagerMetrics>(mMockProcessInfo);
    }

    void TearDown() override {
        mMetrics.reset();
        TestServiceManager::setMockAm(nullptr);
    }

    static sp<TestServiceManager> sTestSm;
    sp<MockActivityManager> mMockAm;
    sp<TestProcessInfo> mMockProcessInfo;
    std::unique_ptr<ResourceManagerMetrics> mMetrics;
};

sp<TestServiceManager> ResourceManagerMetricsTest::sTestSm = nullptr;

// Helper to initialize ClientInfoParcel
static ClientInfoParcel makeClientInfo(
        int32_t pid, int32_t uid, int64_t id, const std::string& name, int32_t importance = 0) {
    return ClientInfoParcel{
            .pid = pid, .uid = uid, .id = id, .name = name, .importance = importance};
}

// Helper to initialize ClientConfigParcel
static ClientConfigParcel makeClientConfig(
        bool encoder, MediaResourceSubType type, int32_t width, int32_t height, int64_t id,
        const ClientInfoParcel& clientInfo) {
    ClientConfigParcel config;
    config.codecType = type;
    config.isEncoder = encoder;
    config.width = width;
    config.height = height;
    config.timeStamp = systemTime(SYSTEM_TIME_MONOTONIC) / 1000LL;
    config.id = id;
    config.clientInfo = clientInfo;
    return config;
}

TEST_F(ResourceManagerMetricsTest, testCodecConcurrentCounts) {
    const int32_t pid1 = 101;
    const int32_t uid1 = 1001;
    const int64_t clientId1 = 1;
    const int32_t pid2 = 102;
    const int32_t uid2 = 1002;
    const int64_t clientId2 = 2;

    ClientInfoParcel client1 = makeClientInfo(pid1, uid1, clientId1, "client1");
    ClientInfoParcel client2 = makeClientInfo(pid2, uid2, clientId2, "client2");

    // Start a HW Video Decoder on pid1
    ClientConfigParcel config1 = makeClientConfig(
            false, MediaResourceSubType::kHwVideoCodec, 1920, 1080, clientId1, client1);
    mMetrics->notifyClientStarted(config1);

    // Verify current pixel count
    EXPECT_EQ(1920 * 1080, mMetrics->getCurrentConcurrentPixelCount(pid1));
    EXPECT_EQ(1920 * 1080, mMetrics->getPeakConcurrentPixelCount(pid1));

    // Start a SW Video Encoder on pid2
    ClientConfigParcel config2 = makeClientConfig(
            true, MediaResourceSubType::kSwVideoCodec, 1280, 720, clientId2, client2);
    mMetrics->notifyClientStarted(config2);

    EXPECT_EQ(1280 * 720, mMetrics->getCurrentConcurrentPixelCount(pid2));
    EXPECT_EQ(1280 * 720, mMetrics->getPeakConcurrentPixelCount(pid2));

    // Dump should contain concurrent codec usage info
    std::string dumpStr = mMetrics->dump();
    EXPECT_NE(std::string::npos, dumpStr.find("Applications Codec Usage:"));
    EXPECT_TRUE(dumpStr.find("VideoDec[ HW: 1 ]") != std::string::npos) << "Dump was: " << dumpStr;
    EXPECT_TRUE(dumpStr.find("VideoEnc[ SW: 1 ]") != std::string::npos) << "Dump was: " << dumpStr;

    // Stop config1
    mMetrics->notifyClientStopped(config1);
    EXPECT_EQ(0, mMetrics->getCurrentConcurrentPixelCount(pid1));
    EXPECT_EQ(1920 * 1080, mMetrics->getPeakConcurrentPixelCount(pid1));  // Peak remains

    // Release client1
    mMetrics->notifyClientReleased(client1);

    // Release client2 without explicit stop (should trigger stop internally)
    mMetrics->notifyClientReleased(client2);
    EXPECT_EQ(0, mMetrics->getCurrentConcurrentPixelCount(pid2));
    EXPECT_EQ(1280 * 720, mMetrics->getPeakConcurrentPixelCount(pid2));
}

TEST_F(ResourceManagerMetricsTest, testPixelCounts) {
    const int32_t pid = 201;
    const int32_t uid = 2001;
    const int64_t clientId = 10;

    ClientInfoParcel client = makeClientInfo(pid, uid, clientId, "client");
    ClientConfigParcel config = makeClientConfig(
            false, MediaResourceSubType::kHwVideoCodec, 1920, 1080, clientId, client);

    mMetrics->notifyClientStarted(config);
    EXPECT_EQ(1920 * 1080, mMetrics->getCurrentConcurrentPixelCount(pid));

    // Change resolution
    ClientConfigParcel newConfig = makeClientConfig(
            false, MediaResourceSubType::kHwVideoCodec, 3840, 2160, clientId, client);
    mMetrics->notifyClientConfigChanged(newConfig);

    // Current should be updated to new resolution, peak should also be updated
    EXPECT_EQ(3840 * 2160, mMetrics->getCurrentConcurrentPixelCount(pid));
    EXPECT_EQ(3840 * 2160, mMetrics->getPeakConcurrentPixelCount(pid));

    // Change to smaller resolution
    ClientConfigParcel smallerConfig = makeClientConfig(
            false, MediaResourceSubType::kHwVideoCodec, 1280, 720, clientId, client);
    mMetrics->notifyClientConfigChanged(smallerConfig);

    // Current should decrease, peak should remain at 4K
    EXPECT_EQ(1280 * 720, mMetrics->getCurrentConcurrentPixelCount(pid));
    EXPECT_EQ(3840 * 2160, mMetrics->getPeakConcurrentPixelCount(pid));

    mMetrics->notifyClientStopped(smallerConfig);
    EXPECT_EQ(0, mMetrics->getCurrentConcurrentPixelCount(pid));
    EXPECT_EQ(3840 * 2160, mMetrics->getPeakConcurrentPixelCount(pid));
}

TEST_F(ResourceManagerMetricsTest, testProcessTermination) {
    const int32_t pid = 301;
    const uid_t uid = 3001;
    const int64_t clientId = 100;

    mMockProcessInfo->setProcessExistent(pid, true);

    ClientInfoParcel client = makeClientInfo(pid, uid, clientId, "client");
    ClientConfigParcel config = makeClientConfig(
            false, MediaResourceSubType::kHwVideoCodec, 1920, 1080, clientId, client);

    // This will also add the pid to UidObserver
    mMetrics->notifyClientStarted(config);
    EXPECT_EQ(1920 * 1080, mMetrics->getCurrentConcurrentPixelCount(pid));

    sp<IUidObserver> observer = mMockAm->getRegisteredObserver();
    ASSERT_NE(nullptr, observer);

    // Simulate process death
    mMockProcessInfo->setProcessExistent(pid, false);
    observer->onUidGone(uid, false);

    // Metrics for this process should be removed
    EXPECT_EQ(0, mMetrics->getCurrentConcurrentPixelCount(pid));
    EXPECT_EQ(0, mMetrics->getPeakConcurrentPixelCount(pid));

    std::string dumpStr = mMetrics->dump();
    // The dump should not contain info for pid 301 anymore
    EXPECT_EQ(std::string::npos, dumpStr.find("PID[301]"));
}

TEST_F(ResourceManagerMetricsTest, testClientReleasedKilled) {
    const int32_t pid = 401;
    const uid_t uid = 4001;
    const int64_t clientId = 1000;

    mMockProcessInfo->setProcessExistent(pid, true);

    ClientInfoParcel client = makeClientInfo(pid, uid, clientId, "client");
    ClientConfigParcel config = makeClientConfig(
            false, MediaResourceSubType::kHwVideoCodec, 1920, 1080, clientId, client);

    mMetrics->notifyClientStarted(config);

    // Release client with releasedByClient = false (simulating kill)
    mMetrics->notifyClientReleased(client, false /* releasedByClient */);

    sp<IUidObserver> observer = mMockAm->getRegisteredObserver();
    ASSERT_NE(nullptr, observer);

    // Simulate process death
    mMockProcessInfo->setProcessExistent(pid, false);
    observer->onUidGone(uid, false);

    // We can't easily assert the exitReason pushed to stats, but we can verify that
    // the process metrics are cleaned up.
    EXPECT_EQ(0, mMetrics->getCurrentConcurrentPixelCount(pid));
}

TEST_F(ResourceManagerMetricsTest, testStatsPixelsAndStatus) {
    const int32_t pid = 501;
    const uid_t uid = 5001;
    const int64_t clientId = 50001;

    ClientInfoParcel client = makeClientInfo(pid, uid, clientId, "client");

    // Test pushReclaimAtom with empty target clients (failed reclaim, no clients)
    std::vector<int> priorities = {100}; // requester priority
    std::vector<ClientInfo> emptyTargets;
    // Should not crash
    mMetrics->pushReclaimAtom(client, priorities, emptyTargets, false /* reclaimed */);

    // Test pushReclaimAtom with some target clients (successful reclaim)
    std::vector<ClientInfo> targets = {ClientInfo(502, 5002, 50002)};
    priorities.push_back(200); // target priority
    // Should not crash
    mMetrics->pushReclaimAtom(client, priorities, targets, true /* reclaimed */);

    // Test pushResourceStatusAtom with empty resources
    std::vector<MediaResourceParcel> emptyResources;
    // Should not crash
    mMetrics->pushResourceStatusAtom(client, true /* isCodecStarted */,
                                     true /* isResourcesAvailable */,
                                     true /* doesResourceTrackingMatch */,
                                     emptyResources, emptyResources);

    // Test pushResourceStatusAtom with some resources
    std::vector<MediaResourceParcel> resources;
    MediaResourceParcel res;
    res.type = MediaResourceType::kSecureCodec;
    res.subType = MediaResourceSubType::kHwVideoCodec;
    res.value = 1;
    resources.push_back(res);
    // Should not crash
    mMetrics->pushResourceStatusAtom(client, true /* isCodecStarted */,
                                     true /* isResourcesAvailable */,
                                     true /* doesResourceTrackingMatch */,
                                     resources, resources);
}

}  // namespace android
