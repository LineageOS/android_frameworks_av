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

#ifndef ANDROID_RESOURCEMANAGERSERVICE_TEST_UTILS_H
#define ANDROID_RESOURCEMANAGERSERVICE_TEST_UTILS_H

#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <android/binder_process.h>
#include <binder/IActivityManager.h>
#include <binder/IPCThreadState.h>
#include <binder/IServiceManager.h>
#include <binder/IUidObserver.h>

#include "ResourceManagerService.h"
#include <aidl/android/media/BnResourceManagerClient.h>
#include <media/MediaResource.h>
#include <media/MediaResourcePolicy.h>
#include <media/stagefright/foundation/ADebug.h>
#include <mediautils/ProcessInfoInterface.h>

namespace android {

using Status = ::ndk::ScopedAStatus;
using ::aidl::android::media::BnResourceManagerClient;
using ::aidl::android::media::IResourceManagerService;
using ::aidl::android::media::IResourceManagerClient;
using ::aidl::android::media::MediaResourceParcel;

// Shared test constants
static const int kTestPid1 = 30;
static const int kTestUid1 = 1010;
static const int kTestPid2 = 20;
static const int kTestUid2 = 1011;
static const int kLowPriorityPid = 40;
static const int kMidPriorityPid = 25;
static const int kHighPriorityPid = 10;
static const int kLowPriorityClientId = 1111;
static const int kMidPriorityClientId = 2222;
static const int kHighPriorityClientId = 3333;
static const int32_t kHighestCodecImportance = 0;
static const int32_t kLowestCodecImportance = 100;
static const int32_t kMidCodecImportance = 50;

int64_t getId(const std::shared_ptr<IResourceManagerClient>& client);

struct TestProcessInfo : public ProcessInfoInterface {
    TestProcessInfo();
    virtual ~TestProcessInfo();

    bool getPriority(int pid, int* priority) override;
    bool isPidTrusted(int pid) override;
    bool isPidUidTrusted(int pid, int uid) override;
    bool overrideProcessInfo(int pid, int procState, int oomScore) override;
    void removeProcessInfoOverride(int pid) override;

    // Integrated from MockProcessInfo
    void setProcessExistent(int32_t pid, bool existent);
    bool checkProcessExistent(
            const std::vector<int32_t>& pids, std::vector<bool>* existent) override;

    void setPidUntrusted(int pid);
    void setPidUidUntrusted(int pid, int uid);

private:
    struct OverrideInfo {
        int procState;
        int oomScore;
    };
    std::mutex mLock;
    std::set<int> mUntrustedPids;
    std::set<std::pair<int, int>> mUntrustedPidUids;
    std::set<int32_t> mAlivePids;
    std::map<int, OverrideInfo> mOverrides;
    DISALLOW_EVIL_CONSTRUCTORS(TestProcessInfo);
};

struct TestSystemCallback : public ResourceManagerService::SystemCallbackInterface {
    TestSystemCallback();
    virtual ~TestSystemCallback();

    enum EventType {
        INVALID = -1,
        VIDEO_ON = 0,
        VIDEO_OFF = 1,
        VIDEO_RESET = 2,
        CPUSET_ENABLE = 3,
        CPUSET_DISABLE = 4,
    };

    struct EventEntry {
        EventType type;
        int arg;
    };

    void noteStartVideo(int uid) override;
    void noteStopVideo(int uid) override;
    void noteResetVideo() override;
    bool requestCpusetBoost(bool enable) override;

    size_t eventCount();
    EventType lastEventType();
    EventEntry lastEvent();

private:
    EventEntry mLastEvent;
    size_t mEventCount;
    DISALLOW_EVIL_CONSTRUCTORS(TestSystemCallback);
};

struct TestClient : public BnResourceManagerClient {
    TestClient(
            int pid, int uid, int32_t clientImportance,
            const std::shared_ptr<ResourceManagerService>& service);
    virtual ~TestClient();

    Status reclaimResource(bool* _aidl_return) override;
    Status getName(::std::string* _aidl_return) override;

    bool checkIfReclaimedAndReset();

    void setShouldBlockInReclaim(bool block);
    void setBlockDurationInReclaim(int ms);
    void waitForReclaimToBlock();

    int pid() const { return mPid; }
    int uid() const { return mUid; }
    int32_t clientImportance() const { return mClientImportance; }

private:
    std::mutex mReclaimLock;
    std::condition_variable mReclaimCv;
    bool mShouldBlockInReclaim = false;
    int mBlockDurationMs = 0;
    bool mReclaimBlocked = false;
    bool mWasReclaimResourceCalled = false;
    int mPid;
    int mUid;
    int32_t mClientImportance = 0;
    std::weak_ptr<ResourceManagerService> mService;
    DISALLOW_EVIL_CONSTRUCTORS(TestClient);
};

bool operator==(
        const TestSystemCallback::EventEntry& lhs, const TestSystemCallback::EventEntry& rhs);

using EventType = TestSystemCallback::EventType;
using EventEntry = TestSystemCallback::EventEntry;

// Mock ActivityManager to capture IUidObserver registration
class MockActivityManager : public BnInterface<IActivityManager> {
public:
    MockActivityManager();
    virtual ~MockActivityManager() = default;

    int openContentUri(const String16&) override;
    status_t registerUidObserver(
            const sp<IUidObserver>& observer, const int32_t event, const int32_t cutpoint,
            const String16& callingPackage) override;
    status_t registerUidObserverForUids(
            const sp<IUidObserver>&, const int32_t, const int32_t, const String16&,
            const int32_t[], size_t, sp<IBinder>&) override;
    status_t unregisterUidObserver(const sp<IUidObserver>& observer) override;

    status_t addUidToObserver(const sp<IBinder>&, const String16&, int32_t) override;
    status_t removeUidFromObserver(const sp<IBinder>&, const String16&, int32_t) override;
    bool isUidActive(const uid_t, const String16&) override;
    int32_t getUidProcessState(const uid_t, const String16&) override;
    status_t checkPermission(const String16&, const pid_t, const uid_t, int32_t*) override;
    status_t logFgsApiBegin(int32_t, int32_t, int32_t) override;
    status_t logFgsApiEnd(int32_t, int32_t, int32_t) override;
    status_t logFgsApiStateChanged(int32_t, int32_t, int32_t, int32_t) override;
    status_t registerProcessObserver(const sp<app::IProcessObserver>&) override;
    status_t unregisterProcessObserver(const sp<app::IProcessObserver>&) override;
    status_t getRunningAppProcesses(std::vector<app::RunningAppProcessInfo>*) override;

    status_t linkToDeath(
            const sp<DeathRecipient>& recipient, void* cookie = nullptr,
            uint32_t flags = 0) override;
    status_t unlinkToDeath(
            const wp<DeathRecipient>& recipient, void* cookie = nullptr, uint32_t flags = 0,
            wp<DeathRecipient>* outRecipient = nullptr) override;

    sp<IUidObserver> getRegisteredObserver();
    int32_t getRegisteredEvent();

    // Helpers for testing AMS death & recovery
    void triggerDeath();
    void resetRegistrationHistory();

private:
    std::mutex mLock;
    sp<IUidObserver> mRegisteredObserver;
    int32_t mEvent;
    wp<DeathRecipient> mDeathRecipient;
    DISALLOW_EVIL_CONSTRUCTORS(MockActivityManager);
};

// Test ServiceManager to intercept "activity" lookup locally within the process
class TestServiceManager : public IServiceManager, public BBinder {
public:
    TestServiceManager();
    virtual ~TestServiceManager() = default;

    static void setMockAm(const sp<MockActivityManager>& mockAm);

    sp<IInterface> queryLocalInterface(const String16& descriptor) override;
    const String16& getInterfaceDescriptor() const override;
    IBinder* onAsBinder() override;

    sp<IBinder> getService(const String16& name) const override;
    sp<IBinder> checkService(const String16& name) const override;

    status_t addService(const String16&, const sp<IBinder>&, bool, int) override;
    Vector<String16> listServices(int) override;
    sp<IBinder> waitForService(const String16& name) override;

    bool isDeclared(const String16&) override;
    Vector<String16> getDeclaredInstances(const String16&) override;
    std::optional<String16> updatableViaApex(const String16&) override;
    Vector<String16> getUpdatableNames(const String16&) override;
    std::optional<ConnectionInfo> getConnectionInfo(const String16&) override;

    status_t registerForNotifications(
            const String16& name, const sp<LocalRegistrationCallback>& callback) override;
    status_t unregisterForNotifications(
            const String16&, const sp<LocalRegistrationCallback>&) override;
    std::vector<ServiceDebugInfo> getServiceDebugInfo() override;
    void enableAddServiceCache(bool) override;
    bool checkServiceAccess(
            const String16&, pid_t, uid_t, const String16&, const String16&) override;

private:
    static std::recursive_mutex sLock;
    static sp<MockActivityManager> sMockAm;
    DISALLOW_EVIL_CONSTRUCTORS(TestServiceManager);
};

#define CHECK_STATUS_TRUE(conditionThatUpdatesResult)          \
    do {                                                       \
        bool result = false;                                   \
        EXPECT_TRUE((conditionThatUpdatesResult).isOk());      \
        EXPECT_TRUE(result);                                   \
    } while (false)

#define CHECK_STATUS_FALSE(conditionThatUpdatesResult)         \
    do {                                                       \
        bool result = true;                                    \
        EXPECT_TRUE((conditionThatUpdatesResult).isOk());      \
        EXPECT_FALSE(result);                                  \
    } while (false)

class ResourceManagerServiceTestBase : public ::testing::Test {
public:
    static TestClient* toTestClient(std::shared_ptr<IResourceManagerClient> testClient);

    ResourceManagerServiceTestBase(bool newRM = false);
    virtual ~ResourceManagerServiceTestBase() = default;

    void SetUp() override;
    void TearDown() override;

    std::shared_ptr<IResourceManagerClient> createTestClient(
            int pid, int uid, int32_t importance = 0);

    sp<TestSystemCallback> mSystemCB;
    sp<TestProcessInfo> mProcessInfo;
    std::shared_ptr<ResourceManagerService> mService;
    std::shared_ptr<IResourceManagerClient> mTestClient1;
    std::shared_ptr<IResourceManagerClient> mTestClient2;
    std::shared_ptr<IResourceManagerClient> mTestClient3;

protected:
    static bool isEqualResources(
            const std::vector<MediaResourceParcel>& resources1, const ResourceList& resources2);
    static void expectEqResourceInfo(
            const ResourceInfo& info, int uid, std::shared_ptr<IResourceManagerClient> client,
            const std::vector<MediaResourceParcel>& resources);

    bool mNewRM = false;
};

}  // namespace android

#endif  // ANDROID_RESOURCEMANAGERSERVICE_TEST_UTILS_H
