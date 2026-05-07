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

#define LOG_TAG "UidObserver_test"
#include <utils/Log.h>

#include <gtest/gtest.h>
#include <android/binder_process.h>
#include "UidObserver.h"
#include "ResourceManagerServiceTestUtils.h"

namespace android {


// Test class for UidObserver
class UidObserverTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        sTestSm = new TestServiceManager();
        setDefaultServiceManager(sTestSm);
    }

    void SetUp() override {
        // Start thread pool to handle callbacks
        ABinderProcess_startThreadPool();

        mMockAm = new MockActivityManager();
        TestServiceManager::setMockAm(mMockAm);

        mMockProcessInfo = new TestProcessInfo();

        mTerminatedPids.clear();
        mTerminatedUids.clear();

        mUidObserver = new UidObserver(
                mMockProcessInfo, [this](int32_t pid, uid_t uid) {
                    std::lock_guard<std::mutex> lock(mCallbackLock);
                    mTerminatedPids.push_back(pid);
                    mTerminatedUids.push_back(uid);
                });
    }

    void TearDown() override {
        mUidObserver->stop();
        TestServiceManager::setMockAm(nullptr);
    }

    static sp<TestServiceManager> sTestSm;
    sp<MockActivityManager> mMockAm;
    sp<TestProcessInfo> mMockProcessInfo;
    sp<UidObserver> mUidObserver;

    std::mutex mCallbackLock;
    std::vector<int32_t> mTerminatedPids;
    std::vector<uid_t> mTerminatedUids;
};

sp<TestServiceManager> UidObserverTest::sTestSm = nullptr;

TEST_F(UidObserverTest, testStartStop) {
    // Initially not registered
    EXPECT_EQ(nullptr, mMockAm->getRegisteredObserver());

    // Start observer, should trigger registration
    mUidObserver->start();

    // Verify registered with correct flags
    sp<IUidObserver> observer = mMockAm->getRegisteredObserver();
    ASSERT_NE(nullptr, observer);
    EXPECT_EQ(ActivityManager::UID_OBSERVER_GONE, mMockAm->getRegisteredEvent());

    // Stop observer, should unregister
    mUidObserver->stop();
    EXPECT_EQ(nullptr, mMockAm->getRegisteredObserver());
}

TEST_F(UidObserverTest, testOnUidGoneSinglePid) {
    const int32_t kTestPid = 101;
    const uid_t kTestUid = 1001;

    mUidObserver->add(kTestPid, kTestUid);
    mUidObserver->start();

    sp<IUidObserver> observer = mMockAm->getRegisteredObserver();
    ASSERT_NE(nullptr, observer);

    // Set process as dead
    mMockProcessInfo->setProcessExistent(kTestPid, false);

    // Trigger UID gone
    observer->onUidGone(kTestUid, false);

    // Verify callback received
    std::lock_guard<std::mutex> lock(mCallbackLock);
    ASSERT_EQ(1, mTerminatedPids.size());
    EXPECT_EQ(kTestPid, mTerminatedPids[0]);
    EXPECT_EQ(kTestUid, mTerminatedUids[0]);
}

TEST_F(UidObserverTest, testOnUidGoneMultiplePids) {
    const int32_t kTestPid1 = 101;
    const int32_t kTestPid2 = 102;
    const uid_t kTestUid = 1001;

    mUidObserver->add(kTestPid1, kTestUid);
    mUidObserver->add(kTestPid2, kTestUid);
    mUidObserver->start();

    sp<IUidObserver> observer = mMockAm->getRegisteredObserver();
    ASSERT_NE(nullptr, observer);

    // Simulate: PID1 is dead, PID2 is still alive
    mMockProcessInfo->setProcessExistent(kTestPid1, false);
    mMockProcessInfo->setProcessExistent(kTestPid2, true);

    // Trigger UID gone
    observer->onUidGone(kTestUid, false);

    // Verify only PID1 reported as terminated
    {
        std::lock_guard<std::mutex> lock(mCallbackLock);
        ASSERT_EQ(1, mTerminatedPids.size());
        EXPECT_EQ(kTestPid1, mTerminatedPids[0]);
        EXPECT_EQ(kTestUid, mTerminatedUids[0]);
    }

    // Clear callbacks for next step
    {
        std::lock_guard<std::mutex> lock(mCallbackLock);
        mTerminatedPids.clear();
        mTerminatedUids.clear();
    }

    // Now simulate PID2 also dies
    mMockProcessInfo->setProcessExistent(kTestPid2, false);

    // Trigger UID gone again
    observer->onUidGone(kTestUid, false);

    // Verify PID2 now reported
    {
        std::lock_guard<std::mutex> lock(mCallbackLock);
        ASSERT_EQ(1, mTerminatedPids.size());
        EXPECT_EQ(kTestPid2, mTerminatedPids[0]);
        EXPECT_EQ(kTestUid, mTerminatedUids[0]);
    }
}

TEST_F(UidObserverTest, testOnUidGoneAllPidsDead) {
    const int32_t kTestPid1 = 101;
    const int32_t kTestPid2 = 102;
    const uid_t kTestUid = 1001;

    mUidObserver->add(kTestPid1, kTestUid);
    mUidObserver->add(kTestPid2, kTestUid);
    mUidObserver->start();

    sp<IUidObserver> observer = mMockAm->getRegisteredObserver();
    ASSERT_NE(nullptr, observer);

    // Simulate both PIDs are dead
    mMockProcessInfo->setProcessExistent(kTestPid1, false);
    mMockProcessInfo->setProcessExistent(kTestPid2, false);

    // Trigger UID gone
    observer->onUidGone(kTestUid, false);

    // Verify both reported
    std::lock_guard<std::mutex> lock(mCallbackLock);
    ASSERT_EQ(2, mTerminatedPids.size());
    // Order might depend on set traversal, but both should be there
    EXPECT_TRUE(mTerminatedPids[0] == kTestPid1 || mTerminatedPids[0] == kTestPid2);
    EXPECT_TRUE(mTerminatedPids[1] == kTestPid1 || mTerminatedPids[1] == kTestPid2);
    EXPECT_NE(mTerminatedPids[0], mTerminatedPids[1]);
}

TEST_F(UidObserverTest, testActivityManagerDeathAndRecovery) {
    mUidObserver->start();
    ASSERT_NE(nullptr, mMockAm->getRegisteredObserver());

    // Simulate AMS death
    mMockAm->triggerDeath();

    // Reset registration history in mock to verify re-registration
    mMockAm->resetRegistrationHistory();
    ASSERT_EQ(nullptr, mMockAm->getRegisteredObserver());

    // Simulate AMS recovery (service re-registered)
    sp<IServiceManager::LocalRegistrationCallback> callback = mUidObserver;
    callback->onServiceRegistration(String16("activity"), mMockAm);

    // Verify re-registered successfully
    ASSERT_NE(nullptr, mMockAm->getRegisteredObserver());
}

TEST_F(UidObserverTest, testNoReRegistrationIfAlreadyRegistered) {
    mUidObserver->start();
    ASSERT_NE(nullptr, mMockAm->getRegisteredObserver());

    // Reset registration history in mock to verify no-op
    mMockAm->resetRegistrationHistory();
    ASSERT_EQ(nullptr, mMockAm->getRegisteredObserver());

    // Simulate spurious service registration notification (already registered)
    sp<IServiceManager::LocalRegistrationCallback> callback = mUidObserver;
    callback->onServiceRegistration(String16("activity"), mMockAm);

    // Should NOT re-register
    ASSERT_EQ(nullptr, mMockAm->getRegisteredObserver());
}

}  // namespace android
