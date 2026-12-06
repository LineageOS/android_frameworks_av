/*
**
** Copyright 2023, The Android Open Source Project
**
** Licensed under the Apache License, Version 2.0 (the "License");
** you may not use this file except in compliance with the License.
** You may obtain a copy of the License at
**
**     http://www.apache.org/licenses/LICENSE-2.0
**
** Unless required by applicable law or agreed to in writing, software
** distributed under the License is distributed on an "AS IS" BASIS,
** WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
** See the License for the specific language governing permissions and
** limitations under the License.
*/

//#define LOG_NDEBUG 0
#define LOG_TAG "ResourceManagerServiceNew"
#include <utils/Log.h>

#include <chrono>

#include <binder/IPCThreadState.h>
#include <mediautils/ProcessInfo.h>

#include <android_media_codec.h>
#include <aidl/android/hardware/media/c2/IComponent.h>
#include "DefaultResourceModel.h"
#include "ClientImportanceReclaimPolicy.h"
#include "ProcessPriorityReclaimPolicy.h"
#include "ResourceManagerMetrics.h"
#include "ResourceManagerServiceNew.h"
#include "ResourceTracker.h"
#include "ServiceLog.h"

namespace android {

namespace {
// Timeout for resource reclamation cleanup to prevent permanent deadlocks.
// Under normal operation, cleanup takes < 50ms.
constexpr std::chrono::milliseconds kCleanupTimeout{200};
}  // namespace

ResourceManagerServiceNew::ResourceManagerServiceNew(
        const sp<ProcessInfoInterface>& processInfo,
        const sp<SystemCallbackInterface>& systemResource) :
  ResourceManagerService(processInfo, systemResource) {
    if (android::media::codec::reclaim_resources_on_process_frozen()) {
        mReleaseThreadRunning = true;
        mReleaseThread = std::thread(&ResourceManagerServiceNew::releaseLoop, this);
    }
}

ResourceManagerServiceNew::~ResourceManagerServiceNew() {
    if (android::media::codec::reclaim_resources_pending_removal_coalesce_fix()) {
        std::vector<std::shared_ptr<PidCleanupContext>> contextsToSignal;
        {
            std::unique_lock<std::mutex> lock(mLock);
            mIsShuttingDown = true;

            // Copy contexts to a local vector to avoid holding mLock while acquiring context->mutex
            for (auto& [pid, context] : mPendingCleanups) {
                contextsToSignal.push_back(context);
            }
        } // mLock is released here

        // Signal all active contexts without holding mLock
        for (const auto& context : contextsToSignal) {
            std::scoped_lock contextLock(context->mutex);
            context->released = true;
            context->active = false;
            context->cv.notify_all();
        }

        // Re-acquire mLock to wait for the map to become empty
        {
            std::unique_lock<std::mutex> lock(mLock);
            mMapEmptyCv.wait(lock, [this] { return mPendingCleanups.empty(); });
        }
    }
    if (android::media::codec::reclaim_resources_on_process_frozen()) {
        {
            std::scoped_lock lock{mReleaseLock};
            mReleaseThreadRunning = false;
            mReleaseCondition.notify_all();
        }
        if (mReleaseThread.joinable()) {
            mReleaseThread.join();
        }
    }
}

void ResourceManagerServiceNew::init() {
    // Create the Resource Tracker
    mResourceTracker = std::make_shared<ResourceTracker>(ref<ResourceManagerServiceNew>(),
                                                         mProcessInfo);
    setUpResourceModels();
    setUpReclaimPolicies();
}

void ResourceManagerServiceNew::setUpResourceModels() {
    std::scoped_lock lock{mLock};
    // Create/Configure the default resource model.
    if (mResourceModel == nullptr) {
        mResourceModel = std::make_unique<DefaultResourceModel>(
                mResourceTracker,
                mSupportsMultipleSecureCodecs,
                mSupportsSecureWithNonSecureCodec);
    } else {
        DefaultResourceModel* resourceModel =
            static_cast<DefaultResourceModel*>(mResourceModel.get());
        resourceModel->config(mSupportsMultipleSecureCodecs, mSupportsSecureWithNonSecureCodec);
    }
}

void ResourceManagerServiceNew::setUpReclaimPolicies() {
    mReclaimPolicies.clear();
    // Add Reclaim policies based on:
    // - the Process priority (oom score)
    // - the client/codec importance.
    setReclaimPolicy(true /* processPriority */, true /* clientImportance */);
}

Status ResourceManagerServiceNew::config(const std::vector<MediaResourcePolicyParcel>& policies) {
    Status status = ResourceManagerService::config(policies);
    // Change in the config dictates update to the resource model.
    setUpResourceModels();
    return status;
}

void ResourceManagerServiceNew::setObserverService(
        const std::shared_ptr<ResourceObserverService>& observerService) {
    ResourceManagerService::setObserverService(observerService);
    mResourceTracker->setResourceObserverService(observerService);
}

Status ResourceManagerServiceNew::addResource(
        const ClientInfoParcel& clientInfo,
        const std::shared_ptr<IResourceManagerClient>& client,
        const std::vector<MediaResourceParcel>& resources) {
    int32_t pid = clientInfo.pid;
    int32_t uid = clientInfo.uid;
    int64_t clientId = clientInfo.id;
    String8 log = String8::format("addResource(pid %d, uid %d clientId %lld, resources %s)",
            pid, uid, (long long) clientId, getString(resources).c_str());
    mServiceLog->add(log);

    std::scoped_lock lock{mLock};
    // log resource availability status
    logResourceAvailability(clientInfo, true /* codec has been started */, resources);

    mResourceTracker->addResource(clientInfo, client, resources);
    notifyResourceGranted(pid, resources);

    return Status::ok();
}

Status ResourceManagerServiceNew::removeResource(
        const ClientInfoParcel& clientInfo,
        const std::vector<MediaResourceParcel>& resources) {
    int32_t pid = clientInfo.pid;
    int32_t uid = clientInfo.uid;
    int64_t clientId = clientInfo.id;
    String8 log = String8::format("removeResource(pid %d, uid %d clientId %lld, resources %s)",
            pid, uid, (long long) clientId, getString(resources).c_str());
    mServiceLog->add(log);

    std::scoped_lock lock{mLock};
    mResourceTracker->removeResource(clientInfo, resources);
    return Status::ok();
}

Status ResourceManagerServiceNew::removeClient(const ClientInfoParcel& clientInfo) {
    removeResource(clientInfo, true /*checkValid*/);
    return Status::ok();
}

Status ResourceManagerServiceNew::removeResource(const ClientInfoParcel& clientInfo,
                                                 bool checkValid) {
    int32_t pid = clientInfo.pid;
    int32_t uid = clientInfo.uid;
    int64_t clientId = clientInfo.id;
    String8 log = String8::format("removeResource(pid %d, uid %d clientId %lld)",
            pid, uid, (long long) clientId);
    mServiceLog->add(log);

    std::scoped_lock lock{mLock};
    if (mResourceTracker->removeResource(clientInfo, checkValid)) {
        mResourceManagerMetrics->notifyClientReleased(clientInfo, checkValid);
    }
    return Status::ok();
}

Status ResourceManagerServiceNew::reclaimResource(
        const ClientInfoParcel& clientInfo,
        const std::vector<MediaResourceParcel>& resources,
        bool* _aidl_return) {
    return ResourceManagerService::reclaimResource(clientInfo, resources, _aidl_return);
}

bool ResourceManagerServiceNew::overridePid_l(int32_t originalPid, int32_t newPid) {
    return mResourceTracker->overridePid(originalPid, newPid);
}

Status ResourceManagerServiceNew::overridePid(int originalPid, int newPid) {
    return ResourceManagerService::overridePid(originalPid, newPid);
}

bool ResourceManagerServiceNew::overrideProcessInfo_l(
        const std::shared_ptr<IResourceManagerClient>& client,
        int pid,
        int procState,
        int oomScore) {
    return mResourceTracker->overrideProcessInfo(client, pid, procState, oomScore);
}

Status ResourceManagerServiceNew::overrideProcessInfo(
        const std::shared_ptr<IResourceManagerClient>& client,
        int pid,
        int procState,
        int oomScore) {
    return ResourceManagerService::overrideProcessInfo(client, pid, procState, oomScore);
}

void ResourceManagerServiceNew::removeProcessInfoOverride(int pid) {
    std::scoped_lock lock{mLock};

    mResourceTracker->removeProcessInfoOverride(pid);
}

Status ResourceManagerServiceNew::markClientForPendingRemoval(const ClientInfoParcel& clientInfo) {
    int32_t pid = clientInfo.pid;
    int64_t clientId = clientInfo.id;
    String8 log = String8::format(
            "markClientForPendingRemoval(pid %d, clientId %lld)",
            pid, (long long) clientId);
    mServiceLog->add(log);

    std::scoped_lock lock{mLock};
    mResourceTracker->markClientForPendingRemoval(clientInfo);
    return Status::ok();
}

// Old implementation
Status ResourceManagerServiceNew::reclaimResourcesFromClientsPendingRemovalOld(int32_t pid) {
    String8 log = String8::format("reclaimResourcesFromClientsPendingRemoval(pid %d)", pid);
    mServiceLog->add(log);

    std::vector<ClientInfo> targetClients;
    {
        std::scoped_lock lock{mLock};
        mResourceTracker->getClientsMarkedPendingRemoval(pid, targetClients);
    }

    if (!targetClients.empty()) {
        reclaimUnconditionallyFrom(targetClients);
    }
    return Status::ok();
}

std::shared_ptr<ResourceManagerServiceNew::PidCleanupContext>
ResourceManagerServiceNew::getOrCreateCleanupContext_l(int32_t pid) {
    auto it = mPendingCleanups.find(pid);
    if (it == mPendingCleanups.end()) {
        auto context = std::make_shared<PidCleanupContext>();
        mPendingCleanups[pid] = context;
        context->waiters = 1;
        return context;
    }
    it->second->waiters++;
    return it->second;
}

void ResourceManagerServiceNew::releaseCleanupContext(
        int32_t pid, const std::shared_ptr<PidCleanupContext>& context) {
    std::scoped_lock lock{mLock};
    context->waiters--;
    if (context->waiters == 0) {
        mPendingCleanups.erase(pid);
        if (mPendingCleanups.empty()) {
            mMapEmptyCv.notify_all();
        }
    }
}

/**
 * Reclaims resources from clients that have been marked "pending removal" for the given PID.
 *
 * CONCURRENCY DESIGN AND PROBLEM SOLVING:
 * ---------------------------------------
 * 1. The Problem:
 *    When an App is being killed or undergoes rapid codec transitions, multiple threads or
 *    processes can concurrently invoke reclaimResourcesFromClientsPendingRemoval(pid).
 *    If executed naively, this triggers multiple parallel, redundant resource reclamation sweeps
 *    for the same process. This causes heavy binder transaction overhead and race
 *    conditions where subsequent callers falsely assume resources are available while
 *    the first sweep is still active.
 *
 * 2. The Solution (Coalescing & Serialization):
 *    We serialize and coalesce concurrent sweeps for the same PID using a per-PID Cleanup Context:
 *    - The first thread to call gets or creates a PidCleanupContext, sets it to `active`, and
 *      performs the actual resource reclamation (outbound binder calls).
 *    - Concurrent threads calling with the same PID will detect that a cleanup is already `active`
 *      and block, waiting on a condition variable (`context->cv`).
 *      - Once the active thread completes the sweep, it sets `active` to false and notifies all
 *      waiting threads.
 *    - The waiting threads wake up, see that the cleanup is done, and return immediately without
 *      performing another redundant sweep.
 *
 * 3. Self-Healing Timeout:
 *    To prevent deadlocks or App Hangs (ANRs) in case the active thread gets stuck indefinitely
 *    in an outbound binder call, we cap the blocking wait of concurrent threads at 200ms
 *    (kCleanupTimeout). If a waiting thread times out, it aborts the wait and returns
 *    `Status::fromStatus(WOULD_BLOCK)` to signal the caller to retry.
 *
 * 4. RAII Lifecycle Management (CleanupContextGuard):
 *    We use an RAII guard `CleanupContextGuard` to manage the context's reference count (`waiters`)
 *    and ensure its safe eviction from the global map (`mPendingCleanups`) on all exit paths
 *    (successful completion, timeout, or service shutdown).
 *
 * 5. Destructor Safety & Teardown:
 *    During service destructor shutdown:
 *    - We set `mIsShuttingDown = true` and mark all active contexts as `released = true`.
 *    - We notify all waiting threads to abort immediately and return `DEAD_OBJECT`.
 *    - The destructor blocks (`mMapEmptyCv.wait`) until all active/waiting threads have safely
 *      exited the service, preventing use-after-free crashes.
 */
Status ResourceManagerServiceNew::reclaimResourcesFromClientsPendingRemoval(int32_t pid) {
    if (!android::media::codec::reclaim_resources_pending_removal_coalesce_fix()) {
        // Old implementation
        return reclaimResourcesFromClientsPendingRemovalOld(pid);
    }

    // RAII Guard to manage the reference count and lifecycle of a PidCleanupContext.
    // On destruction (exit of reclaimResourcesFromClientsPendingRemoval), it automatically
    // calls releaseCleanupContext to decrement the waiters count, evict the context from
    // the global map if it's the last reference, and notify the service destructor if needed.
    class CleanupContextGuard {
    public:
        CleanupContextGuard(ResourceManagerServiceNew* service, int32_t pid,
                            std::shared_ptr<PidCleanupContext> context)
            : mService(service), mPid(pid), mContext(std::move(context)) {}
        ~CleanupContextGuard() {
            mService->releaseCleanupContext(mPid, mContext);
        }
    private:
        ResourceManagerServiceNew* mService;
        int32_t mPid;
        std::shared_ptr<PidCleanupContext> mContext;
    };

    String8 log = String8::format("reclaimResourcesFromClientsPendingRemoval(pid %d)", pid);
    mServiceLog->add(log);

    std::shared_ptr<PidCleanupContext> context;
    {
        std::scoped_lock lock{mLock};
        if (mIsShuttingDown) {
            return Status::fromStatus(DEAD_OBJECT);
        }
        context = getOrCreateCleanupContext_l(pid);
    }

    // RAII Guard to handle cleanup on exit (including early returns)
    CleanupContextGuard guard(this, pid, context);

    std::unique_lock<std::mutex> contextLock(context->mutex);
    auto deadline = std::chrono::steady_clock::now() + kCleanupTimeout;
    bool timedOut = false;

    // Block if another cleanup is active for this PID, with a self-healing timeout.
    if (context->active) {
        ALOGV("reclaimResourcesFromClientsPendingRemoval(pid %d): waiting for active cleanup", pid);
        bool success = context->cv.wait_until(contextLock, deadline, [&context] {
            return !context->active || context->released;
        });
        if (!success) {
            timedOut = true;
            ALOGW("reclaimResourcesFromClientsPendingRemoval(pid %d): cleanup timed out", pid);
        }
    }

    if (context->released || timedOut) {
        return timedOut ? Status::fromStatus(WOULD_BLOCK) : Status::fromStatus(DEAD_OBJECT);
    }

    std::vector<ClientInfo> targetClients;
    bool runCleanup = false;
    {
        std::scoped_lock lock{mLock};
        if (!mIsShuttingDown) {
            mResourceTracker->getClientsMarkedPendingRemoval(pid, targetClients);
            if (!targetClients.empty()) {
                context->active = true;
                runCleanup = true;
            }
        }
    }

    if (runCleanup) {
        ALOGV("reclaimResourcesFromClientsPendingRemoval(pid %d): starting reclaim for %zu clients",
              pid, targetClients.size());
        contextLock.unlock();
        reclaimUnconditionallyFrom(targetClients);
        contextLock.lock();
        context->active = false;
        context->cv.notify_all();
    } else {
        context->cv.notify_all();
    }

    return Status::ok();
}

Status ResourceManagerServiceNew::notifyClientCreated(const ClientInfoParcel& clientInfo) {
    mResourceManagerMetrics->notifyClientCreated(clientInfo);
    return Status::ok();
}

Status ResourceManagerServiceNew::notifyClientStarted(const ClientConfigParcel& clientConfig) {
    mResourceManagerMetrics->notifyClientStarted(clientConfig);
    return Status::ok();
}

Status ResourceManagerServiceNew::notifyClientStopped(const ClientConfigParcel& clientConfig) {
    mResourceManagerMetrics->notifyClientStopped(clientConfig);
    return Status::ok();
}

Status ResourceManagerServiceNew::notifyClientConfigChanged(
        const ClientConfigParcel& clientConfig) {
    {
        // Update the ResourceTracker about the change in the configuration.
        std::scoped_lock lock{mLock};
        mResourceTracker->updateClientImportance(clientConfig.clientInfo);
    }
    mResourceManagerMetrics->notifyClientConfigChanged(clientConfig);
    return Status::ok();
}

Status ResourceManagerServiceNew::getMediaResourceUsageReport(
        std::vector<MediaResourceParcel>* resources) {
    if (!resources) {
        return Status::fromStatus(INVALID_OPERATION);
    }

    resources->clear();
    {
        std::scoped_lock lock{mLock};
        *resources = mResourceTracker->getMediaResourceUsageReport();
    }

    return Status::ok();
}

Status ResourceManagerServiceNew::registerSystemResource(
        const std::vector<MediaResourceParcel>& resources) {
    std::scoped_lock lock{mLock};
    mResourceModel->registerSystemResource(resources);
    return Status::ok();
}

inline bool ResourceManagerServiceNew::checkResourceAvailability_l(
    const std::vector<MediaResourceParcel>& resourcesNeeded,
    std::vector<MediaResourceParcel>* resourcesAvailable) const {
    return mResourceModel->checkResourceAvailability(resourcesNeeded, resourcesAvailable);
}

Status ResourceManagerServiceNew::checkResourceAvailability(
        const std::vector<MediaResourceParcel>& resourcesNeeded,
        bool* _aidl_return) {
    if (_aidl_return) {
        std::scoped_lock lock{mLock};
        *_aidl_return = checkResourceAvailability_l(resourcesNeeded, nullptr);
    }
    return Status::ok();
}

Status ResourceManagerServiceNew::updateResource(
        const ClientInfoParcel& clientInfo,
        const std::vector<MediaResourceParcel>& resources) {
    int32_t pid = clientInfo.pid;
    int32_t uid = clientInfo.uid;
    int64_t clientId = clientInfo.id;
    String8 log = String8::format("updateResource(pid %d, uid %d clientId %lld, resources %s)",
            pid, uid, (long long) clientId, getString(resources).c_str());
    mServiceLog->add(log);

    std::scoped_lock lock{mLock};
    mResourceTracker->updateResource(clientInfo, resources);

    return Status::ok();
}

void ResourceManagerServiceNew::logResourceAvailability(
        const ClientInfoParcel& clientInfo,
        bool isCodecStarted,
        const std::vector<MediaResourceParcel>& resources) {
    std::vector<MediaResourceParcel> systemResources;
    systemResources.reserve(resources.size());
    for (const MediaResourceParcel& res : resources) {
        // Ignore the other resource types.
        if (res.type >= MediaResourceType::kHwResourceTypeMin) {
            systemResources.push_back(res);
        }
    }
    if (systemResources.empty()) {
        // No system resources. So nothing to do.
        return;
    }
    std::vector<MediaResourceParcel> resourcesAvailable;
    bool available = checkResourceAvailability_l(systemResources, &resourcesAvailable);
    // If the codec has started, we expect resource to be available.
    // If the codec failed to start, we expect resource to be unavailable.
    bool doesResourceTrackingMatch = (isCodecStarted == available);
    if (!doesResourceTrackingMatch) {
        // Log this info only when we see mismatch in resource tracking.
        std::string resourcesAvailableInfo = toString(resourcesAvailable);
        std::string resourcesInRequestInfo = toString(systemResources);
        String8 log = String8::format(
                "ResourceTracking mismatched for [%lld: %s] codec "
                "while %s "
                "Available System Resources: %s "
                "Resources In Request: %s",
                (long long) clientInfo.id, clientInfo.name.c_str(),
                isCodecStarted ? "starting" : "reclaiming",
                resourcesAvailableInfo.c_str(),
                resourcesInRequestInfo.c_str());
        mServiceLog->add(log);
        ALOGE("%s: %s", __func__, log.c_str());
    }

    mResourceManagerMetrics->pushResourceStatusAtom(clientInfo, isCodecStarted, available,
                                                    doesResourceTrackingMatch,
                                                    resourcesAvailable,
                                                    systemResources);
}

std::vector<MediaResourceParcel> ResourceManagerServiceNew::getAvailableResource() const {
    std::scoped_lock lock{mLock};
    return mResourceModel->getAvailableResources();
}

void ResourceManagerServiceNew::getResourceTrackingDetails(int* events, int* matches) const {
    std::scoped_lock lock{mLock};
    return mResourceManagerMetrics->getResourceTrackingDetails(events, matches);
}

void ResourceManagerServiceNew::getResourceDump(std::string& resourceLog) const {
    std::scoped_lock lock{mLock};
    mResourceTracker->dump(resourceLog);
}

binder_status_t ResourceManagerServiceNew::dump(int fd, const char** args, uint32_t numArgs) {
    return ResourceManagerService::dump(fd, args, numArgs);
}

bool ResourceManagerServiceNew::getTargetClients(
        const ClientInfoParcel& clientInfo,
        const std::vector<MediaResourceParcel>& resources,
        std::vector<ClientInfo>& targetClients) {
    int32_t callingPid = clientInfo.pid;
    std::scoped_lock lock{mLock};
    if (!mProcessInfo->isPidTrusted(callingPid)) {
        pid_t actualCallingPid = IPCThreadState::self()->getCallingPid();
        ALOGW("%s called with untrusted pid %d, using actual calling pid %d", __FUNCTION__,
                callingPid, actualCallingPid);
        callingPid = actualCallingPid;
    }

    // Use the Resource Model to get a list of all the clients that hold the
    // needed/requested resources.
    uint32_t callingImportance = std::max(0, clientInfo.importance);
    ReclaimRequestInfo reclaimRequestInfo{callingPid, clientInfo.id, callingImportance, resources};
    std::vector<ClientInfo> clients;
    if (!mResourceModel->getAllClients(reclaimRequestInfo, clients)) {
        if (clients.empty()) {
            ALOGI("%s: There aren't any clients with given resources. Nothing to reclaim",
                  __func__);
            return false;
        }
        // Since there was a conflict, we need to reclaim all clients.
        targetClients = std::move(clients);
    } else {
        // Select a client among those have the needed resources.
        getClientForResource_l(reclaimRequestInfo, clients, targetClients);
    }
    return !targetClients.empty();
}

void ResourceManagerServiceNew::getClientForResource_l(
        const ReclaimRequestInfo& reclaimRequestInfo,
        const std::vector<ClientInfo>& clients,
        std::vector<ClientInfo>& targetClients) {
    int callingPid = reclaimRequestInfo.mCallingPid;

    // Before looking into other processes, check if we have clients marked for
    // pending removal in the same process.
    ClientInfo targetClient;
    for (const MediaResourceParcel& resource : reclaimRequestInfo.mResources) {
        if (mResourceTracker->getBiggestClientPendingRemoval(callingPid, resource.type,
                                                             resource.subType, targetClient)) {
            targetClients.emplace_back(targetClient);
            return;
        }
    }

    // Run through all the reclaim policies until a client to reclaim from is identified.
    for (std::unique_ptr<IReclaimPolicy>& reclaimPolicy : mReclaimPolicies) {
        if (reclaimPolicy->getClients(reclaimRequestInfo, clients, targetClients)) {
            return;
        }
    }
}

bool ResourceManagerServiceNew::getLowestPriorityBiggestClient_l(
        const ResourceRequestInfo& resourceRequestInfo,
        ClientInfo& clientInfo) {
    //NOTE: This function is used only by the test: ResourceManagerServiceTest
    if (resourceRequestInfo.mResource == nullptr) {
        return false;
    }

    // Use the DefaultResourceModel to get all the clients with the resources requested.
    std::vector<MediaResourceParcel> resources{*resourceRequestInfo.mResource};
    ReclaimRequestInfo reclaimRequestInfo{resourceRequestInfo.mCallingPid,
                                          resourceRequestInfo.mClientId,
                                          0, // default importance
                                          resources};
    std::vector<ClientInfo> clients;
    mResourceModel->getAllClients(reclaimRequestInfo, clients);

    // Use the ProcessPriorityReclaimPolicy to select a client to reclaim from.
    std::unique_ptr<IReclaimPolicy> reclaimPolicy
        = std::make_unique<ProcessPriorityReclaimPolicy>(mResourceTracker);
    std::vector<ClientInfo> targetClients;
    if (reclaimPolicy->getClients(reclaimRequestInfo, clients, targetClients)) {
        if (!targetClients.empty()) {
            clientInfo = targetClients[0];
            return true;
        }
    }

    return false;
}

bool ResourceManagerServiceNew::getPriority_l(int pid, int* priority) const {
    return mResourceTracker->getPriority(pid, priority);
}

bool ResourceManagerServiceNew::getLowestPriorityPid_l(
        MediaResource::Type type, MediaResource::SubType subType,
        int* lowestPriorityPid, int* lowestPriority) {
    //NOTE: This function is used only by the test: ResourceManagerServiceTest
    return mResourceTracker->getLowestPriorityPid(type, subType,
                                                  *lowestPriorityPid,
                                                  *lowestPriority);
}

bool ResourceManagerServiceNew::getAllClients_l(
        const ResourceRequestInfo& resourceRequestInfo,
        std::vector<ClientInfo>& clientsInfo) {
    //NOTE: This function is used only by the test: ResourceManagerServiceTest
    MediaResource::Type type = resourceRequestInfo.mResource->type;
    // Get the list of all clients that has requested resources.
    std::vector<ClientInfo> clients;
    mResourceTracker->getAllClients(resourceRequestInfo, clients);

    // Check is there any high priority process holding up the resources already.
    for (const ClientInfo& info : clients) {
        if (!isCallingPriorityHigher_l(resourceRequestInfo.mCallingPid, info.mPid)) {
            // some higher/equal priority process owns the resource,
            // this request can't be fulfilled.
            ALOGE("%s: can't reclaim resource %s from pid %d", __func__, asString(type), info.mPid);
            return false;
        }
        clientsInfo.emplace_back(info);
    }
    if (clientsInfo.size() == 0) {
        ALOGV("%s: didn't find any resource %s", __func__, asString(type));
    }
    return true;
}

std::shared_ptr<IResourceManagerClient> ResourceManagerServiceNew::getClient_l(
        int pid, const int64_t& clientId) const {
    return mResourceTracker->getClient(pid, clientId);
}

bool ResourceManagerServiceNew::removeClient_l(int pid, const int64_t& clientId) {
    return mResourceTracker->removeClient(pid, clientId);
}

const std::map<int, ResourceInfos>& ResourceManagerServiceNew::getResourceMap() const {
    return mResourceTracker->getResourceMap();
}

void ResourceManagerServiceNew::setReclaimPolicy(bool processPriority, bool clientImportance) {
    mReclaimPolicies.clear();
    if (processPriority) {
        // Process priority (oom score) as the Default reclaim policy.
        mReclaimPolicies.push_back(std::make_unique<ProcessPriorityReclaimPolicy>(
            mResourceTracker));
    }
    if (clientImportance) {
        mReclaimPolicies.push_back(std::make_unique<ClientImportanceReclaimPolicy>(
            mResourceTracker));
    }
}

Status ResourceManagerServiceNew::setClientHandle(const ClientInfoParcel& clientInfo,
                                                  const ::ndk::SpAIBinder& clientHandle) {
    int32_t pid = clientInfo.pid;
    int64_t clientId = clientInfo.id;
    String8 log = String8::format(
            "setClientHandle(pid %d, clientId %lld, clientHandle %p)",
            pid, (long long) clientId, clientHandle.get());
    mServiceLog->add(log);

    if (android::media::codec::reclaim_resources_on_process_frozen()) {
        std::scoped_lock lock{mLock};
        mResourceTracker->setClientHandle(clientInfo, clientHandle);
    }

    return Status::ok();
}

bool ResourceManagerServiceNew::hasReadyFrozenPids_l() const {
    if (mFrozenPidsWithTime.empty()) return false;
    auto now = std::chrono::steady_clock::now();
    for (const auto& [pid, freezeTime] : mFrozenPidsWithTime) {
        if (now - freezeTime >= kQuietTimeThreshold) {
            return true;
        }
    }
    return false;
}

void ResourceManagerServiceNew::onProcessFrozen(int32_t pid, uid_t uid) {
    if (!android::media::codec::reclaim_resources_on_process_frozen()) {
        return;
    }

    String8 log = String8::format("onProcessFrozen(pid %d, uid %d)", pid, uid);
    mServiceLog->add(log);

    // Add it to mFrozenPidsWithTime and notify the release thread.
    // Recording the freeze time allows the release thread to debounce this freeze event,
    // filtering out rapid transient freeze-unfreeze transitions.
    {
        std::scoped_lock lock{mReleaseLock};
        mUnfrozenPids.erase(pid); // Latest state is frozen
        mFrozenPidsWithTime[pid] = std::chrono::steady_clock::now(); // Record freeze time
    }
    mReleaseCondition.notify_one();
}

void ResourceManagerServiceNew::onProcessUnfrozen(int32_t pid, uid_t uid) {
    String8 log = String8::format("onProcessUnfrozen(pid %d, uid %d)", pid, uid);
    mServiceLog->add(log);

    // Add it to mUnfrozenPids and notify the release thread.
    // Erasing from mFrozenPidsWithTime effectively cancels any pending freeze release
    // if the app unfroze quickly (within the 1-second debounce window), ensuring
    // zero latency for app recovery.
    {
        std::scoped_lock lock{mReleaseLock};
        mFrozenPidsWithTime.erase(pid); // CANCEL pending freeze
        mUnfrozenPids.insert(pid);     // Process immediately on wakeup
    }
    mReleaseCondition.notify_one();
}

void ResourceManagerServiceNew::releaseLoop() {
    using ::aidl::android::hardware::media::c2::IComponent;

    while (true) {
        std::vector<int32_t> pidsToRelease;
        std::set<int32_t> unfrozenPids;

        {
            std::unique_lock lock{mReleaseLock};

            // FLAT SINGLE WAIT:
            // If we have no immediate work (no unfrozen PIDs, and no ready frozen PIDs),
            // wait (either we are notified of ending release thread OR we have an unfrozen process
            // OR until the next ready PID's timeout).
            // We use 'if' because the outer 'while(true)' loop will naturally handle spurious
            // wakeups and timeout recalculations on the next iteration.
            if (mReleaseThreadRunning && mUnfrozenPids.empty() && !hasReadyFrozenPids_l()) {
                std::chrono::steady_clock::time_point nextWakeupTime =
                        std::chrono::steady_clock::time_point::max();
                for (const auto& [pid, freezeTime] : mFrozenPidsWithTime) {
                    auto readyTime = freezeTime + kQuietTimeThreshold;
                    if (nextWakeupTime > readyTime) {
                        nextWakeupTime = readyTime;
                    }
                }

                if (nextWakeupTime == std::chrono::steady_clock::time_point::max()) {
                    mReleaseCondition.wait(lock);
                } else {
                    mReleaseCondition.wait_until(lock, nextWakeupTime);
                }
            }

            if (!mReleaseThreadRunning) {
                break;
            }

            // Extract unfrozen PIDs to process immediately (zero latency)
            unfrozenPids.swap(mUnfrozenPids);

            // Collect frozen PIDs that have been frozen for >= 1 second
            auto now = std::chrono::steady_clock::now();
            auto it = mFrozenPidsWithTime.begin();
            while (it != mFrozenPidsWithTime.end()) {
                auto freezeTime = it->second;
                if (now - freezeTime >= kQuietTimeThreshold) {
                    pidsToRelease.push_back(it->first);
                    it = mFrozenPidsWithTime.erase(it); // Remove from global map
                } else {
                    ++it;
                }
            }
        }

        // Process Unfrozen PIDs (Immediate Client-side Reclaim)
        for (int32_t pid : unfrozenPids) {
            // SAFETY NET: Check if the app was frozen again in the background.
            // If so, abort to avoid synchronous hang/kill of the frozen app.
            {
                std::scoped_lock lock{mReleaseLock};
                if (mFrozenPidsWithTime.count(pid) > 0) {
                    ALOGD("releaseLoop: aborting client-side reclaim for pid %d "
                          "as it has frozen again", pid);
                    continue;
                }
            }
            reclaimResourcesFromClientsPendingRemoval(pid);
        }

        // Process Ready Frozen PIDs (Server-side Release with 1s Debounce)
        for (int32_t pid : pidsToRelease) {
            // SAFETY NET: Check if the app unfroze while we were waiting/processing.
            // If so, abort to avoid tearing down active codecs of a running app.
            {
                std::scoped_lock lock{mReleaseLock};
                if (mUnfrozenPids.count(pid) > 0) {
                    ALOGD("releaseLoop: aborting server-side release for pid %d "
                          "as it has unfrozen", pid);
                    continue;
                }
            }
            std::vector<std::pair<ClientInfo, ::ndk::SpAIBinder>> clients;
            {
                std::scoped_lock lock{mLock};
                mResourceTracker->getClientInfoAndHandles(pid, clients);
            }

            if (clients.empty()) {
                continue;
            }

            for (const auto& [clientInfo, handle] : clients) {
                if (handle == nullptr) continue;

                ClientInfoParcel clientInfoParcel{.pid = static_cast<int32_t>(clientInfo.mPid),
                                                  .uid = static_cast<int32_t>(clientInfo.mUid),
                                                  .id = clientInfo.mClientId};
                std::shared_ptr<IComponent> component = IComponent::fromBinder(handle);
                if (component == nullptr) {
                    std::scoped_lock lock{mLock};
                    mResourceTracker->markClientForPendingRemoval(clientInfoParcel);
                    continue;
                }

                ::ndk::ScopedAStatus status = component->release();
                if (status.isOk()) {
                    std::scoped_lock lock{mLock};
                    mResourceTracker->markClientForPendingRemoval(clientInfoParcel);
                    mResourceTracker->setClientHandle(clientInfoParcel, nullptr);
                } else {
                    ALOGW("releaseLoop: Failed to release HAL component!");
                    std::scoped_lock lock{mLock};
                    mResourceTracker->markClientForPendingRemoval(clientInfoParcel);
                }
            }
        }
    }
}

} // namespace android
