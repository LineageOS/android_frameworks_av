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

#define LOG_TAG "ResourceManagerServiceTestUtils"
#include <utils/Log.h>

#include "ResourceManagerServiceTestUtils.h"

namespace android {

int64_t getId(const std::shared_ptr<IResourceManagerClient>& client) {
    return (int64_t)client.get();
}

// ----------------------------------------------------------------------------
// TestProcessInfo
// ----------------------------------------------------------------------------

TestProcessInfo::TestProcessInfo() {}
TestProcessInfo::~TestProcessInfo() {}

bool TestProcessInfo::getPriority(int pid, int* priority) {
    std::lock_guard<std::mutex> lock(mLock);
    auto it = mOverrides.find(pid);
    if (it != mOverrides.end()) {
        *priority = it->second.oomScore;
        return true;
    }
    // For testing, use pid as priority.
    // Lower the value higher the priority.
    *priority = pid;
    return true;
}

bool TestProcessInfo::isPidTrusted(int pid) {
    std::lock_guard<std::mutex> lock(mLock);
    return mUntrustedPids.find(pid) == mUntrustedPids.end();
}

bool TestProcessInfo::isPidUidTrusted(int pid, int uid) {
    std::lock_guard<std::mutex> lock(mLock);
    return mUntrustedPidUids.find({pid, uid}) == mUntrustedPidUids.end();
}

bool TestProcessInfo::overrideProcessInfo(int pid, int procState, int oomScore) {
    std::lock_guard<std::mutex> lock(mLock);
    mOverrides[pid] = OverrideInfo{procState, oomScore};
    return true;
}

void TestProcessInfo::removeProcessInfoOverride(int pid) {
    std::lock_guard<std::mutex> lock(mLock);
    mOverrides.erase(pid);
}

void TestProcessInfo::setProcessExistent(int32_t pid, bool existent) {
    std::lock_guard<std::mutex> lock(mLock);
    if (existent) {
        mAlivePids.insert(pid);
    } else {
        mAlivePids.erase(pid);
    }
}

bool TestProcessInfo::checkProcessExistent(
        const std::vector<int32_t>& pids, std::vector<bool>* existent) {
    std::lock_guard<std::mutex> lock(mLock);
    existent->clear();
    for (int32_t pid : pids) {
        existent->push_back(mAlivePids.count(pid) > 0);
    }
    return true;
}

void TestProcessInfo::setPidUntrusted(int pid) {
    std::lock_guard<std::mutex> lock(mLock);
    mUntrustedPids.insert(pid);
}

void TestProcessInfo::setPidUidUntrusted(int pid, int uid) {
    std::lock_guard<std::mutex> lock(mLock);
    mUntrustedPidUids.insert({pid, uid});
}
// ----------------------------------------------------------------------------
// TestSystemCallback
// ----------------------------------------------------------------------------

TestSystemCallback::TestSystemCallback()
    : mLastEvent({EventType::INVALID, 0}), mEventCount(0) {}

TestSystemCallback::~TestSystemCallback() {}

void TestSystemCallback::noteStartVideo(int uid) {
    mLastEvent = {EventType::VIDEO_ON, uid};
    mEventCount++;
}

void TestSystemCallback::noteStopVideo(int uid) {
    mLastEvent = {EventType::VIDEO_OFF, uid};
    mEventCount++;
}

void TestSystemCallback::noteResetVideo() {
    mLastEvent = {EventType::VIDEO_RESET, 0};
    mEventCount++;
}

bool TestSystemCallback::requestCpusetBoost(bool enable) {
    mLastEvent = {enable ? EventType::CPUSET_ENABLE : EventType::CPUSET_DISABLE, 0};
    mEventCount++;
    return true;
}

size_t TestSystemCallback::eventCount() {
    return mEventCount;
}

TestSystemCallback::EventType TestSystemCallback::lastEventType() {
    return mLastEvent.type;
}

TestSystemCallback::EventEntry TestSystemCallback::lastEvent() {
    return mLastEvent;
}

// ----------------------------------------------------------------------------
// TestClient
// ----------------------------------------------------------------------------

TestClient::TestClient(
        int pid, int uid, int32_t clientImportance,
        const std::shared_ptr<ResourceManagerService>& service)
    : mPid(pid), mUid(uid), mClientImportance(clientImportance), mService(service) {}

TestClient::~TestClient() {}

Status TestClient::reclaimResource(bool* _aidl_return) {
    {
        std::unique_lock<std::mutex> lock(mReclaimLock);
        if (mShouldBlockInReclaim) {
            mReclaimBlocked = true;
            mReclaimCv.notify_all();
            mReclaimCv.wait(lock, [this] { return !mShouldBlockInReclaim; });
        } else if (mBlockDurationMs > 0) {
            mReclaimBlocked = true;
            mReclaimCv.notify_all();
            mReclaimCv.wait_for(lock, std::chrono::milliseconds(mBlockDurationMs));
            mBlockDurationMs = 0;
            mReclaimBlocked = false;
        }
    }

    ClientInfoParcel clientInfo{
            .pid = static_cast<int32_t>(mPid),
            .uid = static_cast<int32_t>(mUid),
            .id = getId(ref<TestClient>()),
            .name = "none",
            .importance = mClientImportance};
    std::shared_ptr<ResourceManagerService> service = mService.lock();
    if (service) {
        service->removeClient(clientInfo);
    }
    mWasReclaimResourceCalled = true;
    *_aidl_return = true;
    return Status::ok();
}

Status TestClient::getName(::std::string* _aidl_return) {
    *_aidl_return = "test_client";
    return Status::ok();
}

bool TestClient::checkIfReclaimedAndReset() {
    bool wasReclaimResourceCalled = mWasReclaimResourceCalled;
    mWasReclaimResourceCalled = false;
    return wasReclaimResourceCalled;
}

void TestClient::setShouldBlockInReclaim(bool block) {
    std::unique_lock<std::mutex> lock(mReclaimLock);
    mShouldBlockInReclaim = block;
    if (!block) {
        mReclaimCv.notify_all();
    }
}

void TestClient::setBlockDurationInReclaim(int ms) {
    std::unique_lock<std::mutex> lock(mReclaimLock);
    mBlockDurationMs = ms;
}

void TestClient::waitForReclaimToBlock() {
    std::unique_lock<std::mutex> lock(mReclaimLock);
    mReclaimCv.wait(lock, [this] { return mReclaimBlocked; });
}

bool operator==(
        const TestSystemCallback::EventEntry& lhs,
        const TestSystemCallback::EventEntry& rhs) {
    return lhs.type == rhs.type && lhs.arg == rhs.arg;
}

// ----------------------------------------------------------------------------
// MockActivityManager
// ----------------------------------------------------------------------------

MockActivityManager::MockActivityManager() : mRegisteredObserver(nullptr), mEvent(0) {}

int MockActivityManager::openContentUri(const String16&) {
    return -1;
}

status_t MockActivityManager::registerUidObserver(
        const sp<IUidObserver>& observer, const int32_t event, const int32_t /*cutpoint*/,
        const String16& /*callingPackage*/) {
    ALOGI("MockActivityManager::registerUidObserver called with observer %p, event %d",
          observer.get(), event);
    std::lock_guard<std::mutex> lock(mLock);
    mRegisteredObserver = observer;
    mEvent = event;
    return OK;
}

status_t MockActivityManager::registerUidObserverForUids(
        const sp<IUidObserver>&, const int32_t, const int32_t, const String16&,
        const int32_t[], size_t, sp<IBinder>&) {
    return OK;
}

status_t MockActivityManager::unregisterUidObserver(const sp<IUidObserver>& observer) {
    std::lock_guard<std::mutex> lock(mLock);
    if (mRegisteredObserver == observer) {
        mRegisteredObserver = nullptr;
    }
    return OK;
}

status_t MockActivityManager::addUidToObserver(const sp<IBinder>&, const String16&, int32_t) {
    return OK;
}

status_t MockActivityManager::removeUidFromObserver(const sp<IBinder>&, const String16&, int32_t) {
    return OK;
}

bool MockActivityManager::isUidActive(const uid_t, const String16&) {
    return false;
}

int32_t MockActivityManager::getUidProcessState(const uid_t, const String16&) {
    return 0;
}

status_t MockActivityManager::checkPermission(
        const String16&, const pid_t, const uid_t, int32_t*) {
    return OK;
}

status_t MockActivityManager::logFgsApiBegin(int32_t, int32_t, int32_t) {
    return OK;
}

status_t MockActivityManager::logFgsApiEnd(int32_t, int32_t, int32_t) {
    return OK;
}

status_t MockActivityManager::logFgsApiStateChanged(int32_t, int32_t, int32_t, int32_t) {
    return OK;
}

status_t MockActivityManager::registerProcessObserver(const sp<app::IProcessObserver>&) {
    return OK;
}

status_t MockActivityManager::unregisterProcessObserver(const sp<app::IProcessObserver>&) {
    return OK;
}

status_t MockActivityManager::getRunningAppProcesses(
        std::vector<app::RunningAppProcessInfo>*) {
    return OK;
}

status_t MockActivityManager::linkToDeath(
        const sp<DeathRecipient>& recipient, void* /*cookie*/, uint32_t /*flags*/) {
    std::lock_guard<std::mutex> lock(mLock);
    mDeathRecipient = recipient;
    return OK;
}

status_t MockActivityManager::unlinkToDeath(
        const wp<DeathRecipient>& /*recipient*/, void* /*cookie*/, uint32_t /*flags*/,
        wp<DeathRecipient>* /*outRecipient*/) {
    std::lock_guard<std::mutex> lock(mLock);
    mDeathRecipient = nullptr;
    return OK;
}

sp<IUidObserver> MockActivityManager::getRegisteredObserver() {
    std::lock_guard<std::mutex> lock(mLock);
    return mRegisteredObserver;
}

int32_t MockActivityManager::getRegisteredEvent() {
    std::lock_guard<std::mutex> lock(mLock);
    return mEvent;
}

void MockActivityManager::triggerDeath() {
    sp<DeathRecipient> recipient;
    {
        std::lock_guard<std::mutex> lock(mLock);
        recipient = mDeathRecipient.promote();
    }
    if (recipient != nullptr) {
        recipient->binderDied(this);
    }
}

void MockActivityManager::resetRegistrationHistory() {
    std::lock_guard<std::mutex> lock(mLock);
    mRegisteredObserver = nullptr;
}

// ----------------------------------------------------------------------------
// TestServiceManager
// ----------------------------------------------------------------------------

TestServiceManager::TestServiceManager() {}

void TestServiceManager::setMockAm(const sp<MockActivityManager>& mockAm) {
    std::lock_guard<std::recursive_mutex> lock(sLock);
    sMockAm = mockAm;
}

sp<IInterface> TestServiceManager::queryLocalInterface(const String16& descriptor) {
    if (descriptor == getInterfaceDescriptor()) {
        return this;
    }
    return nullptr;
}

const String16& TestServiceManager::getInterfaceDescriptor() const {
    return IServiceManager::getInterfaceDescriptor();
}

IBinder* TestServiceManager::onAsBinder() {
    return this;
}

sp<IBinder> TestServiceManager::getService(const String16& name) const {
    return checkService(name);
}

sp<IBinder> TestServiceManager::checkService(const String16& name) const {
    std::lock_guard<std::recursive_mutex> lock(sLock);
    if (name == String16("activity")) {
        return IInterface::asBinder(sMockAm);
    }
    return nullptr;
}

status_t TestServiceManager::addService(const String16&, const sp<IBinder>&, bool, int) {
    return OK;
}

Vector<String16> TestServiceManager::listServices(int) {
    return Vector<String16>();
}

sp<IBinder> TestServiceManager::waitForService(const String16& name) {
    return checkService(name);
}

bool TestServiceManager::isDeclared(const String16&) {
    return false;
}

Vector<String16> TestServiceManager::getDeclaredInstances(const String16&) {
    return Vector<String16>();
}

std::optional<String16> TestServiceManager::updatableViaApex(const String16&) {
    return std::nullopt;
}

Vector<String16> TestServiceManager::getUpdatableNames(const String16&) {
    return Vector<String16>();
}

std::optional<IServiceManager::ConnectionInfo> TestServiceManager::getConnectionInfo(
        const String16&) {
    return std::nullopt;
}

status_t TestServiceManager::registerForNotifications(
        const String16& name, const sp<LocalRegistrationCallback>& callback) {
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

status_t TestServiceManager::unregisterForNotifications(
        const String16&, const sp<LocalRegistrationCallback>&) {
    return OK;
}

std::vector<IServiceManager::ServiceDebugInfo> TestServiceManager::getServiceDebugInfo() {
    return {};
}

void TestServiceManager::enableAddServiceCache(bool) {}

bool TestServiceManager::checkServiceAccess(
        const String16&, pid_t, uid_t, const String16&, const String16&) {
    return true;
}

std::recursive_mutex TestServiceManager::sLock;
sp<MockActivityManager> TestServiceManager::sMockAm = nullptr;

// ----------------------------------------------------------------------------
// ResourceManagerServiceTestBase
// ----------------------------------------------------------------------------

TestClient* ResourceManagerServiceTestBase::toTestClient(
        std::shared_ptr<IResourceManagerClient> testClient) {
    return static_cast<TestClient*>(testClient.get());
}

ResourceManagerServiceTestBase::ResourceManagerServiceTestBase(bool newRM) : mNewRM(newRM) {
    ALOGI("ResourceManagerServiceTestBase created with %s RM", newRM ? "new" : "old");
}

void ResourceManagerServiceTestBase::SetUp() {
    // Need thread pool to receive callbacks, otherwise oneway callbacks are
    // silently ignored.
    ABinderProcess_startThreadPool();
    mSystemCB = new TestSystemCallback();
    mProcessInfo = new TestProcessInfo();
    if (mNewRM) {
        mService = ResourceManagerService::CreateNew(mProcessInfo, mSystemCB);
    } else {
        mService = ResourceManagerService::CreateOld(mProcessInfo, mSystemCB);
    }
    mTestClient1 = ::ndk::SharedRefBase::make<TestClient>(kTestPid1, kTestUid1, 0, mService);
    mTestClient2 = ::ndk::SharedRefBase::make<TestClient>(kTestPid2, kTestUid2, 0, mService);
    mTestClient3 = ::ndk::SharedRefBase::make<TestClient>(kTestPid2, kTestUid2, 0, mService);
}

void ResourceManagerServiceTestBase::TearDown() {}

std::shared_ptr<IResourceManagerClient> ResourceManagerServiceTestBase::createTestClient(
        int pid, int uid, int32_t importance) {
    return ::ndk::SharedRefBase::make<TestClient>(pid, uid, importance, mService);
}

bool ResourceManagerServiceTestBase::isEqualResources(
        const std::vector<MediaResourceParcel>& resources1, const ResourceList& resources2) {
    ResourceList r1;
    for (size_t i = 0; i < resources1.size(); ++i) {
        r1.addOrUpdate(resources1[i]);
    }
    return r1 == resources2;
}

void ResourceManagerServiceTestBase::expectEqResourceInfo(
        const ResourceInfo& info, int uid, std::shared_ptr<IResourceManagerClient> client,
        const std::vector<MediaResourceParcel>& resources) {
    EXPECT_EQ(uid, info.uid);
    EXPECT_EQ(client, info.client);
    EXPECT_TRUE(isEqualResources(resources, info.resources));
}

}  // namespace android
