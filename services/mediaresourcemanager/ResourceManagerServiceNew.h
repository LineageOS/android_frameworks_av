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

#ifndef ANDROID_MEDIA_RESOURCEMANAGERSERVICENEW_H
#define ANDROID_MEDIA_RESOURCEMANAGERSERVICENEW_H

#include <chrono>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include "ResourceManagerService.h"


namespace android {

class IReclaimPolicy;
class IResourceModel;
class ResourceTracker;

//
// A newer implementation of IResourceManagerService, which
// eventually will replace the older implementation in ResourceManagerService.
//
// To make the transition easier, this implementation overrides the
// private virtual methods from ResourceManagerService.
//
// This implementation is devised to abstract and integrate:
//   - resources into an independent abstraction
//   - resource model as a separate interface (and implementation)
//   - reclaim policy as a separate interface (and implementation)
//
class ResourceManagerServiceNew : public ResourceManagerService {
public:

    explicit ResourceManagerServiceNew(const sp<ProcessInfoInterface>& processInfo,
                                       const sp<SystemCallbackInterface>& systemResource);
    virtual ~ResourceManagerServiceNew();

    // IResourceManagerService interface
    Status config(const std::vector<MediaResourcePolicyParcel>& policies) override;

    Status addResource(const ClientInfoParcel& clientInfo,
                       const std::shared_ptr<IResourceManagerClient>& client,
                       const std::vector<MediaResourceParcel>& resources) override;

    Status updateResource(const ClientInfoParcel& clientInfo,
                          const std::vector<MediaResourceParcel>& resources) override;

    Status removeResource(const ClientInfoParcel& clientInfo,
                          const std::vector<MediaResourceParcel>& resources) override;

    Status removeClient(const ClientInfoParcel& clientInfo) override;

    Status reclaimResource(const ClientInfoParcel& clientInfo,
                           const std::vector<MediaResourceParcel>& resources,
                           bool* _aidl_return) override;

    Status overridePid(int32_t originalPid, int32_t newPid) override;

    Status overrideProcessInfo(const std::shared_ptr<IResourceManagerClient>& client,
                               int32_t pid, int32_t procState, int32_t oomScore) override;

    Status markClientForPendingRemoval(const ClientInfoParcel& clientInfo) override;

    Status reclaimResourcesFromClientsPendingRemoval(int32_t pid) override;

    Status notifyClientCreated(const ClientInfoParcel& clientInfo) override;

    Status notifyClientStarted(const ClientConfigParcel& clientConfig) override;

    Status notifyClientStopped(const ClientConfigParcel& clientConfig) override;

    Status notifyClientConfigChanged(const ClientConfigParcel& clientConfig) override;

    Status getMediaResourceUsageReport(std::vector<MediaResourceParcel>* resources) override;

    Status registerSystemResource(const std::vector<MediaResourceParcel>& resources) override;

    Status checkResourceAvailability(const std::vector<MediaResourceParcel>& resourcesNeeded,
                                     bool* _aidl_return) override;

    Status setClientHandle(const ClientInfoParcel& clientInfo,
                           const ::ndk::SpAIBinder& clientHandle) override;

    binder_status_t dump(int fd, const char** args, uint32_t numArgs) override;

    friend class ResourceTracker;

private:

    // Set up the Resource models.
    void setUpResourceModels();

    // Set up the Reclaim Policies.
    void setUpReclaimPolicies();

    // From the list of clients, pick/select client(s) based on the reclaim policy.
    void getClientForResource_l(
        const ReclaimRequestInfo& reclaimRequestInfo,
        const std::vector<ClientInfo>& clients,
        std::vector<ClientInfo>& targetClients);

    // Initializes the internal state of the ResourceManagerService
    void init() override;

    void setObserverService(
            const std::shared_ptr<ResourceObserverService>& observerService) override;

    // Gets the list of all the clients who own the specified resource type.
    // Returns false if any client belongs to a process with higher priority than the
    // calling process. The clients will remain unchanged if returns false.
    bool getTargetClients(
        const ClientInfoParcel& clientInfo,
        const std::vector<MediaResourceParcel>& resources,
        std::vector<ClientInfo>& targetClients) override;

    // To get notification when a process is frozen.
    void onProcessFrozen(int32_t pid, uid_t uid) override;

    // To get notification when a process is unfrozen.
    void onProcessUnfrozen(int32_t pid, uid_t uid) override;

    // Removes the pid from the override map.
    void removeProcessInfoOverride(int pid) override;

    // override the pid of given process
    bool overridePid_l(int32_t originalPid, int32_t newPid) override;

    // override the process info of given process
    bool overrideProcessInfo_l(const std::shared_ptr<IResourceManagerClient>& client,
                               int pid, int procState, int oomScore) override;

    // Get priority from process's pid
    bool getPriority_l(int pid, int* priority) const override;

    // Get the client for given pid and the clientId from the map
    std::shared_ptr<IResourceManagerClient> getClient_l(
            int pid, const int64_t& clientId) const override;

    // Remove the client for given pid and the clientId from the map
    bool removeClient_l(int pid, const int64_t& clientId) override;

    // Get all the resource status for dump
    void getResourceDump(std::string& resourceLog) const override;

    // Check whether there are enough resources.
    inline bool checkResourceAvailability_l(
            const std::vector<MediaResourceParcel>& resourcesNeeded,
            std::vector<MediaResourceParcel>* resourcesAvailable) const;

    // log OEM/HAL resource availability status in comparison with the required resources.
    void logResourceAvailability(const ClientInfoParcel& clientInfo,
                                 bool isCodecStarted,
                                 const std::vector<MediaResourceParcel>& resources) override;

    // Returns a unmodifiable reference to the internal resource state as a map
    const std::map<int, ResourceInfos>& getResourceMap() const override;

    Status removeResource(const ClientInfoParcel& clientInfo, bool checkValid) override;

    Status reclaimResourcesFromClientsPendingRemovalOld(int32_t pid);

    /**
     * Loop that runs in the release thread to handle the release of
     * components of frozen processes.
     */
    void releaseLoop();

    bool hasReadyFrozenPids_l() const;

    // The following utility functions are used only for testing by ResourceManagerServiceTest
    // START: TEST only functions
    // Gets the list of all the clients who own the specified resource type.
    // Returns false if any client belongs to a process with higher priority than the
    // calling process. The clients will remain unchanged if returns false.
    bool getAllClients_l(const ResourceRequestInfo& resourceRequestInfo,
                         std::vector<ClientInfo>& clientsInfo) override;

    // Gets the client who owns specified resource type from lowest possible priority process.
    // Returns false if the calling process priority is not higher than the lowest process
    // priority. The client will remain unchanged if returns false.
    bool getLowestPriorityBiggestClient_l(
        const ResourceRequestInfo& resourceRequestInfo,
        ClientInfo& clientInfo) override;

    // Gets lowest priority process that has the specified resource type.
    // Returns false if failed. The output parameters will remain unchanged if failed.
    bool getLowestPriorityPid_l(MediaResource::Type type, MediaResource::SubType subType,
                                int* lowestPriorityPid, int* lowestPriority) override;

    // enable/disable process priority based reclaim and client importance based reclaim
    void setReclaimPolicy(bool processPriority, bool clientImportance) override;

    // Get Available resources.
    std::vector<MediaResourceParcel> getAvailableResource() const override;

    void getResourceTrackingDetails(int* events, int* matches) const override;
    // END: TEST only functions

private:
    std::shared_ptr<ResourceTracker> mResourceTracker GUARDED_BY(mLock);
    std::unique_ptr<IResourceModel> mResourceModel GUARDED_BY(mLock);
    std::vector<std::unique_ptr<IReclaimPolicy>> mReclaimPolicies GUARDED_BY(mLock);
    // Represents the synchronization context for a specific PID's cleanup sweep.
    // Concurrent callers with the same PID will coordinate using this context.
    struct PidCleanupContext {
        std::mutex mutex;
        std::condition_variable cv;
        int32_t waiters = 0;             // Number of threads using/waiting on this context
        bool active = false;             // Is a cleanup sweep currently executing?
        bool released = false;           // Abort flag set on service shutdown
    };

    std::shared_ptr<PidCleanupContext> getOrCreateCleanupContext_l(int32_t pid);
    void releaseCleanupContext(int32_t pid, const std::shared_ptr<PidCleanupContext>& context);

    std::map<int32_t, std::shared_ptr<PidCleanupContext>> mPendingCleanups GUARDED_BY(mLock);
    std::condition_variable mMapEmptyCv; // Notified when mPendingCleanups becomes empty
    bool mIsShuttingDown GUARDED_BY(mLock) = false;

    // Release thread and its state.
    std::thread mReleaseThread;
    std::mutex mReleaseLock;
    std::condition_variable mReleaseCondition;
    // Dynamic timeout quiet-time (debounce threshold) for process freeze events.
    // Set to 1 second to safely cover transient app toggling (e.g. user quickly switching
    // back and forth, which takes 300ms-600ms) and system broadcast sync overhead (200ms-800ms)
    // without triggering unnecessary server-side codec releases.
    static constexpr std::chrono::seconds kQuietTimeThreshold{1};

    // Map of frozen app PIDs and their freeze timestamps.
    // We store the timestamp to support a delayed processing of freeze events.
    // This prevents rapid sequential freeze/unfreeze toggles (caused by user toggling
    // or transient background broadcasts) from triggering immediate server-side codec releases.
    std::map<int32_t, std::chrono::steady_clock::time_point> mFrozenPidsWithTime;
    // Set of unfrozen apps pids.
    std::set<int32_t> mUnfrozenPids;
    bool mReleaseThreadRunning = false;
};

// ----------------------------------------------------------------------------
} // namespace android

#endif // ANDROID_MEDIA_RESOURCEMANAGERSERVICENEW_H
