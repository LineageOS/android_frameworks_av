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
#include <binder/IServiceManager.h>
#include <binder/IActivityManager.h>
#include <binder/IUidObserver.h>
#include <android/binder_process.h>
#include "UidObserver.h"
#include <mediautils/ProcessInfoInterface.h>

namespace android {

// Mock ActivityManager to capture IUidObserver registration
class MockActivityManager : public BnInterface<IActivityManager> {
public:
    MockActivityManager() : mRegisteredObserver(nullptr), mEvent(0) {}

    int openContentUri(const String16&) override { return -1; }

    status_t registerUidObserver(const sp<IUidObserver>& observer,
                                 const int32_t event,
                                 const int32_t /*cutpoint*/,
                                 const String16& /*callingPackage*/) override {
        ALOGI("MockActivityManager::registerUidObserver called with observer %p, event %d",
              observer.get(), event);
        std::lock_guard<std::mutex> lock(mLock);
        mRegisteredObserver = observer;
        mEvent = event;
        return OK;
    }

    status_t registerUidObserverForUids(const sp<IUidObserver>&, const int32_t,
                                        const int32_t, const String16&,
                                        const int32_t[], size_t,
                                        sp<IBinder>&) override { return OK; }

    status_t unregisterUidObserver(const sp<IUidObserver>& observer) override {
        std::lock_guard<std::mutex> lock(mLock);
        if (mRegisteredObserver == observer) {
            mRegisteredObserver = nullptr;
        }
        return OK;
    }

    // Overriding other functions without any implementation.
    status_t addUidToObserver(const sp<IBinder>&, const String16&, int32_t) override { return OK; }
    status_t removeUidFromObserver(const sp<IBinder>&, const String16&, int32_t) override {
        return OK;
    }
    bool isUidActive(const uid_t, const String16&) override { return false; }
    int32_t getUidProcessState(const uid_t, const String16&) override { return 0; }
    status_t checkPermission(const String16&, const pid_t, const uid_t, int32_t*) override {
        return OK;
    }
    status_t logFgsApiBegin(int32_t, int32_t, int32_t) override { return OK; }
    status_t logFgsApiEnd(int32_t, int32_t, int32_t) override { return OK; }
    status_t logFgsApiStateChanged(int32_t, int32_t, int32_t, int32_t) override { return OK; }
    status_t registerProcessObserver(const sp<app::IProcessObserver>&) override { return OK; }
    status_t unregisterProcessObserver(const sp<app::IProcessObserver>&) override { return OK; }
    status_t getRunningAppProcesses(
            std::vector<app::RunningAppProcessInfo>*) override {
        return OK;
    }

    status_t linkToDeath(const sp<DeathRecipient>& /*recipient*/,
                         void* /*cookie*/ = nullptr,
                         uint32_t /*flags*/ = 0) override {
        return OK;
    }

    status_t unlinkToDeath(const wp<DeathRecipient>& /*recipient*/,
                           void* /*cookie*/ = nullptr,
                           uint32_t /*flags*/ = 0,
                           wp<DeathRecipient>* /*outRecipient*/ = nullptr) override {
        return OK;
    }

    sp<IUidObserver> getRegisteredObserver() {
        std::lock_guard<std::mutex> lock(mLock);
        return mRegisteredObserver;
    }

    int32_t getRegisteredEvent() {
        std::lock_guard<std::mutex> lock(mLock);
        return mEvent;
    }

private:
    std::mutex mLock;
    sp<IUidObserver> mRegisteredObserver;
    int32_t mEvent;
};

// Test ServiceManager to intercept "activity" lookup locally within the process
class TestServiceManager : public IServiceManager, public BBinder {
public:
    TestServiceManager() {}

    static void setMockAm(const sp<MockActivityManager>& mockAm) {
        std::lock_guard<std::recursive_mutex> lock(sLock);
        sMockAm = mockAm;
    }

    // IInterface overrides
    sp<IInterface> queryLocalInterface(const String16& descriptor) override {
        if (descriptor == getInterfaceDescriptor()) {
            return this;
        }
        return nullptr;
    }

    const String16& getInterfaceDescriptor() const override {
        return IServiceManager::getInterfaceDescriptor();
    }

    IBinder* onAsBinder() override {
        return this;
    }

    sp<IBinder> getService(const String16& name) const override {
        return checkService(name);
    }

    sp<IBinder> checkService(const String16& name) const override {
        std::lock_guard<std::recursive_mutex> lock(sLock);
        if (name == String16("activity")) {
            return IInterface::asBinder(sMockAm);
        }
        return nullptr;
    }

    status_t addService(const String16&, const sp<IBinder>&, bool, int) override { return OK; }
    Vector<String16> listServices(int) override { return Vector<String16>(); }

    sp<IBinder> waitForService(const String16& name) override {
        return checkService(name);
    }

    bool isDeclared(const String16&) override { return false; }
    Vector<String16> getDeclaredInstances(const String16&) override {
        return Vector<String16>();
    }
    std::optional<String16> updatableViaApex(const String16&) override { return std::nullopt; }
    Vector<String16> getUpdatableNames(const String16&) override { return Vector<String16>(); }
    std::optional<ConnectionInfo> getConnectionInfo(const String16&) override {
        return std::nullopt;
    }

    status_t registerForNotifications(const String16& name,
                                      const sp<LocalRegistrationCallback>& callback) override {
        sp<MockActivityManager> mockAm;
        {
            std::lock_guard<std::recursive_mutex> lock(sLock);
            mockAm = sMockAm;
        }
        if (name == String16("activity") && callback != nullptr) {
            // Simulate immediate registration notification
            callback->onServiceRegistration(name, IInterface::asBinder(mockAm));
        }
        return OK;
    }

    status_t unregisterForNotifications(
            const String16&, const sp<LocalRegistrationCallback>&) override {
        return OK;
    }
    std::vector<ServiceDebugInfo> getServiceDebugInfo() override { return {}; }
    void enableAddServiceCache(bool) override {}
    bool checkServiceAccess(const String16&, pid_t, uid_t, const String16&,
                            const String16&) override {
        return true;
    }

private:
    static std::recursive_mutex sLock;
    static sp<MockActivityManager> sMockAm;
};

std::recursive_mutex TestServiceManager::sLock;
sp<MockActivityManager> TestServiceManager::sMockAm = nullptr;

// Mock implementation of ProcessInfoInterface.
struct MockProcessInfo : public ProcessInfoInterface {
    bool getPriority(int, int*) override { return false; }
    bool isPidTrusted(int) override { return true; }
    bool isPidUidTrusted(int, int) override { return true; }
    bool overrideProcessInfo(int, int, int) override { return true; }
    void removeProcessInfoOverride(int) override {}

    void setProcessExistent(int32_t pid, bool existent) {
        std::lock_guard<std::mutex> lock(mLock);
        if (existent) {
            mAlivePids.insert(pid);
        } else {
            mAlivePids.erase(pid);
        }
    }

    bool checkProcessExistent(const std::vector<int32_t>& pids,
                              std::vector<bool>* existent) override {
        std::lock_guard<std::mutex> lock(mLock);
        existent->clear();
        for (int32_t pid : pids) {
            existent->push_back(mAlivePids.count(pid) > 0);
        }
        return true;
    }

private:
    std::mutex mLock;
    std::set<int32_t> mAlivePids;
};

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

        mMockProcessInfo = new MockProcessInfo();

        mTerminatedPids.clear();
        mTerminatedUids.clear();

        mUidObserver = new UidObserver(mMockProcessInfo,
            [this](int32_t pid, uid_t uid) {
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
    sp<MockProcessInfo> mMockProcessInfo;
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

} // namespace android

