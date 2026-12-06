/*
 * Copyright (C) 2020 The Android Open Source Project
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

#define LOG_NDEBUG 0
#define LOG_TAG "ClientManagerTest"

#include <binder/ActivityManager.h>

#include "../utils/ClientManager.h"
#include <gtest/gtest.h>

using namespace android::resource_policy;
using namespace android;

struct TestClient {
    TestClient(int id, int32_t cost, const std::set<int>& conflictingKeys, int32_t ownerId,
            int32_t score, int32_t state, bool isVendorClient, bool sharedMode = false) :
            mId(id), mCost(cost), mConflictingKeys(conflictingKeys),
            mOwnerId(ownerId), mScore(score), mState(state), mIsVendorClient(isVendorClient),
            mSharedMode(sharedMode) {};
    int mId;
    int32_t mCost;    // Int 0..100
    std::set<int> mConflictingKeys;
    int32_t mOwnerId; // PID
    int32_t mScore;   // Priority
    int32_t mState;   // Foreground/background etc
    bool mIsVendorClient;
    bool mSharedMode;
};

using TestClientDescriptor = ClientDescriptor<int, TestClient>;
using TestDescriptorPtr = std::shared_ptr<TestClientDescriptor>;

TestDescriptorPtr makeDescFromTestClient(const TestClient& tc) {
    return std::make_shared<TestClientDescriptor>(/*ID*/tc.mId, tc, tc.mCost, tc.mConflictingKeys,
            tc.mScore, tc.mOwnerId, tc.mState, tc.mIsVendorClient, /*oomScoreOffset*/0,
            tc.mSharedMode);
}

class TestClientManager : public ClientManager<int, TestClient> {
public:
    TestClientManager() {}
    virtual ~TestClientManager() {}
};


// Test ClientMager behavior when there is only one single owner
// The expected behavior is that if one owner (application or vendor) is trying
// to open second camera, it may succeed or not, but the first opened camera
// should never be evicted.
TEST(ClientManagerTest, SingleOwnerMultipleCamera) {

    TestClientManager cm;
    TestClient cam0Client(/*ID*/0, /*cost*/100, /*conflicts*/{1},
            /*ownerId*/ 1000, PERCEPTIBLE_RECENT_FOREGROUND_APP_ADJ,
            ActivityManager::PROCESS_STATE_PERSISTENT_UI, /*isVendorClient*/ false);
    auto cam0Desc = makeDescFromTestClient(cam0Client);
    auto evicted = cm.addAndEvict(cam0Desc);
    ASSERT_EQ(evicted.size(), 0u) << "Evicted list must be empty";

    TestClient cam1Client(/*ID*/1, /*cost*/100, /*conflicts*/{0},
            /*ownerId*/ 1000, PERCEPTIBLE_RECENT_FOREGROUND_APP_ADJ,
            ActivityManager::PROCESS_STATE_PERSISTENT_UI, /*isVendorClient*/ false);
    auto cam1Desc = makeDescFromTestClient(cam1Client);

    // 1. Check with conflicting devices, new client would be evicted
    auto wouldBeEvicted = cm.wouldEvict(cam1Desc);
    ASSERT_EQ(wouldBeEvicted.size(), 1u) << "Evicted list length must be 1";
    ASSERT_EQ(wouldBeEvicted[0]->getKey(), cam1Desc->getKey()) << "cam1 must be evicted";

    cm.removeAll();

    TestClient cam2Client(/*ID*/2, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 1000, PERCEPTIBLE_RECENT_FOREGROUND_APP_ADJ,
            ActivityManager::PROCESS_STATE_PERSISTENT_UI, /*isVendorClient*/ false);
    auto cam2Desc = makeDescFromTestClient(cam2Client);
    evicted = cm.addAndEvict(cam2Desc);
    ASSERT_EQ(evicted.size(), 0u) << "Evicted list must be empty";

    TestClient cam3Client(/*ID*/3, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 1000, PERCEPTIBLE_RECENT_FOREGROUND_APP_ADJ,
            ActivityManager::PROCESS_STATE_PERSISTENT_UI, /*isVendorClient*/ false);
    auto cam3Desc = makeDescFromTestClient(cam3Client);

    // 2. Check without conflicting devices, the pre-existing client won't be evicted
    // In this case, the new client would be granted, but could later be rejected by HAL due to
    // resource cost.
    wouldBeEvicted = cm.wouldEvict(cam3Desc);
    ASSERT_EQ(wouldBeEvicted.size(), 0u) << "Evicted list must be empty";

    cm.removeAll();

    evicted = cm.addAndEvict(cam0Desc);
    ASSERT_EQ(evicted.size(), 0u) << "Evicted list must be empty";

    TestClient cam0ClientNew(/*ID*/0, /*cost*/100, /*conflicts*/{1},
            /*ownerId*/ 1000, PERCEPTIBLE_RECENT_FOREGROUND_APP_ADJ,
            ActivityManager::PROCESS_STATE_PERSISTENT_UI, /*isVendorClient*/ false);
    auto cam0DescNew = makeDescFromTestClient(cam0ClientNew);
    wouldBeEvicted = cm.wouldEvict(cam0DescNew);

    // 3. Check opening the same camera twice will evict the older client
    ASSERT_EQ(wouldBeEvicted.size(), 1u) << "Evicted list length must be 1";
    ASSERT_EQ(wouldBeEvicted[0], cam0Desc) << "cam0 (old) must be evicted";

    // 4. Check that an invalid client (dead process) will be evicted

    cm.removeAll();

    TestClient camDeadClient(/*ID*/ 0, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 1000, INVALID_ADJ,
            ActivityManager::PROCESS_STATE_NONEXISTENT, /*isVendorClient*/ false);
    auto camDeadDesc = makeDescFromTestClient(camDeadClient);
    evicted = cm.addAndEvict(camDeadDesc);
    wouldBeEvicted = cm.wouldEvict(cam0Desc);

    ASSERT_EQ(evicted.size(), 0u) << "Evicted list must be empty";
    ASSERT_EQ(wouldBeEvicted.size(), 1u) << "Evicted list length must be 1";
    ASSERT_EQ(wouldBeEvicted[0], camDeadDesc) << "dead cam must be evicted";

    // 5. Check that a more important client will win

    TestClient cam0ForegroundClient(/*ID*/0, /*cost*/100, /*conflicts*/{1},
            /*ownerId*/ 1000, FOREGROUND_APP_ADJ,
            ActivityManager::PROCESS_STATE_PERSISTENT_UI, /*isVendorClient*/ false);
    auto cam0FgDesc = makeDescFromTestClient(cam0ForegroundClient);

    cm.removeAll();
    evicted = cm.addAndEvict(cam0Desc);
    wouldBeEvicted = cm.wouldEvict(cam0FgDesc);

    ASSERT_EQ(evicted.size(), 0u);
    ASSERT_EQ(wouldBeEvicted.size(), 1u);
    ASSERT_EQ(wouldBeEvicted[0],cam0Desc) << "less important cam0 must be evicted";
}

TEST(ClientManagerTest, SharedCameraMultipleClients) {
    TestClientManager cm;

    // First client opens camera 0 in shared mode (cost = 100, score = 200)
    TestClient cam0ClientA(/*ID*/0, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 1000, 200, ActivityManager::PROCESS_STATE_BOUND_TOP,
            /*isVendorClient*/ false, /*sharedMode*/ true);
    auto cam0DescA = makeDescFromTestClient(cam0ClientA);
    auto evicted = cm.addAndEvict(cam0DescA);
    ASSERT_EQ(evicted.size(), 0u) << "First shared client should not be evicted";

    // Second client (different owner) opens camera 0 in shared mode (cost = 100, score = 0)
    TestClient cam0ClientB(/*ID*/0, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 2000, 0, ActivityManager::PROCESS_STATE_TOP,
            /*isVendorClient*/ false, /*sharedMode*/ true);
    auto cam0DescB = makeDescFromTestClient(cam0ClientB);

    auto wouldBeEvicted = cm.wouldEvict(cam0DescB);
    ASSERT_EQ(wouldBeEvicted.size(), 0u) << "Neither client should be evicted in shared mode";

    // Adding second client should succeed with no evictions
    evicted = cm.addAndEvict(cam0DescB);
    ASSERT_EQ(evicted.size(), 0u) << "Both clients should coexist in shared mode";

    // Third client tries to open different camera 1 (cost = 100) in exclusive mode
    TestClient cam1Client(/*ID*/1, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 3000, 300, ActivityManager::PROCESS_STATE_BOUND_TOP,
            /*isVendorClient*/ false, /*sharedMode*/ false);
    auto cam1Desc = makeDescFromTestClient(cam1Client);
    wouldBeEvicted = cm.wouldEvict(cam1Desc);
    ASSERT_EQ(wouldBeEvicted.size(), 1u);
    ASSERT_EQ(wouldBeEvicted[0], cam1Desc)
            << "Lower priority exclusive camera exceeding total cost should be evicted/rejected";
}

TEST(ClientManagerTest, SharedCameraEvictedByHigherPriorityExclusiveCamera) {
    TestClientManager cm;

    // Two shared clients on camera 0 (cost = 100, scores = 200, 300)
    TestClient cam0ClientA(/*ID*/0, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 1000, 200, ActivityManager::PROCESS_STATE_BOUND_TOP,
            /*isVendorClient*/ false, /*sharedMode*/ true);
    TestClient cam0ClientB(/*ID*/0, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 2000, 300, ActivityManager::PROCESS_STATE_BOUND_TOP,
            /*isVendorClient*/ false, /*sharedMode*/ true);
    auto cam0DescA = makeDescFromTestClient(cam0ClientA);
    auto cam0DescB = makeDescFromTestClient(cam0ClientB);
    cm.addAndEvict(cam0DescA);
    cm.addAndEvict(cam0DescB);

    // Higher-priority exclusive client opens camera 1 (score = 50, cost = 100)
    TestClient cam1Client(/*ID*/1, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 3000, 50, ActivityManager::PROCESS_STATE_TOP,
            /*isVendorClient*/ false, /*sharedMode*/ false);
    auto cam1Desc = makeDescFromTestClient(cam1Client);

    // Both shared clients on camera 0 must be evicted to release the camera hardware
    auto wouldBeEvicted = cm.wouldEvict(cam1Desc);
    ASSERT_EQ(wouldBeEvicted.size(), 2u);
    ASSERT_TRUE(std::find(wouldBeEvicted.begin(), wouldBeEvicted.end(), cam0DescA)
            != wouldBeEvicted.end());
    ASSERT_TRUE(std::find(wouldBeEvicted.begin(), wouldBeEvicted.end(), cam0DescB)
            != wouldBeEvicted.end());
}

TEST(ClientManagerTest, SharedCameraBlocksLowerPriorityExclusiveCamera) {
    TestClientManager cm;

    // Shared client A has higher priority (score = 50), Client B has lower (score = 300)
    TestClient cam0ClientA(/*ID*/0, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 1000, 50, ActivityManager::PROCESS_STATE_TOP,
            /*isVendorClient*/ false, /*sharedMode*/ true);
    TestClient cam0ClientB(/*ID*/0, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 2000, 300, ActivityManager::PROCESS_STATE_BOUND_TOP,
            /*isVendorClient*/ false, /*sharedMode*/ true);
    cm.addAndEvict(makeDescFromTestClient(cam0ClientA));
    cm.addAndEvict(makeDescFromTestClient(cam0ClientB));

    // Incoming exclusive client on camera 1 with intermediate priority (score = 100)
    TestClient cam1Client(/*ID*/1, /*cost*/100, /*conflicts*/{},
            /*ownerId*/ 3000, 100, ActivityManager::PROCESS_STATE_BOUND_TOP,
            /*isVendorClient*/ false, /*sharedMode*/ false);
    auto cam1Desc = makeDescFromTestClient(cam1Client);

    // Cannot evict camera 0 because client A has higher priority, so incoming client is rejected
    auto wouldBeEvicted = cm.wouldEvict(cam1Desc);
    ASSERT_EQ(wouldBeEvicted.size(), 1u);
    ASSERT_EQ(wouldBeEvicted[0], cam1Desc);
}
