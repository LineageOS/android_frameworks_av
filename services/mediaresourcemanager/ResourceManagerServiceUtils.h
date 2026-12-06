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

#ifndef ANDROID_MEDIA_RESOURCEMANAGERSERVICEUTILS_H_
#define ANDROID_MEDIA_RESOURCEMANAGERSERVICEUTILS_H_

#include <map>
#include <set>
#include <memory>
#include <vector>

#include <aidl/android/media/BnResourceManagerService.h>
#include <android/binder_libbinder.h>
#include <media/MediaResource.h>
#include <utils/String8.h>

namespace android {

class ResourceManagerService;

/*
 * ClientLifecycleNotifier to track binder death and frozen state changes.
 */
class ClientLifecycleNotifier : public std::enable_shared_from_this<ClientLifecycleNotifier> {

    // Context defines the cookie that is passed to the DeathRecipient.
    // Since this can maintain more context than a raw pointer, we can
    // validate the scope of ClientLifecycleNotifier, before dereferencing it upon the callback.
    struct CookieContext {
        std::weak_ptr<ClientLifecycleNotifier> mNotifier;
    };
public:
    enum class NotifierType {
        // Monitors the application client (App process) for both death and frozen states.
        // On death, it clears the PID and removes the client's resources.
        // On frozen state change, it triggers callbacks to handle reclaiming resources.
        CLIENT,
        // Monitors the application client (App process) for both death and frozen states.
        // Specifically used for overridden process info.
        // On death, it removes the process info override.
        // On frozen state change, it triggers callbacks to handle reclaiming resources.
        OVERRIDE_CLIENT,
        // Monitors the media component (Codec/HAL process) for death only.
        // On death, it clears the PID and removes the component's resources.
        COMPONENT
    };

    static std::shared_ptr<ClientLifecycleNotifier> Create(
        const ::ndk::SpAIBinder& binder,
        const std::weak_ptr<ResourceManagerService>& service,
        const ::aidl::android::media::ClientInfoParcel& clientInfo,
        NotifierType type = NotifierType::CLIENT);

    ClientLifecycleNotifier(const ::ndk::SpAIBinder& binder,
                            const std::weak_ptr<ResourceManagerService>& service,
                            const ::aidl::android::media::ClientInfoParcel& clientInfo,
                            NotifierType type);

    virtual ~ClientLifecycleNotifier();

    // To perform an action based on binder death.
    virtual void onBinderDied();

    // To perform an action based on binder frozen state change.
    virtual void onBinderFrozen();
    virtual void onBinderUnfrozen();

    android::sp<android::IBinder> getIBinder() const {
        return AIBinder_toPlatformBinder(mBinder.get());
    }

    // Returns the process ID (pid) of the client associated with this notifier.
    int getPid() const {
        return mClientInfo.pid;
    }

private:
    void link();
    void unlink();

    // Implement death recipient callbacks
    static void BinderDiedCallback(void* cookie);
    static void BinderUnlinkedCallback(void* cookie);

    // Bridge for platform binder's frozen state change callback.
    class FrozenStateChangeCallbackBridge;
    android::sp<FrozenStateChangeCallbackBridge> mFrozenCallback;

protected:
    ::ndk::SpAIBinder mBinder;
    std::weak_ptr<ResourceManagerService> mService;
    const ::aidl::android::media::ClientInfoParcel mClientInfo;
    const NotifierType mType;
    CookieContext* mCookie;
    ::ndk::ScopedAIBinder_DeathRecipient mDeathRecipient;
};

class OverrideProcessInfoDeathNotifier : public ClientLifecycleNotifier {
public:
    OverrideProcessInfoDeathNotifier(
        const ::ndk::SpAIBinder& binder,
        const std::weak_ptr<ResourceManagerService>& service,
        const ::aidl::android::media::ClientInfoParcel& clientInfo)
            : ClientLifecycleNotifier(binder, service, clientInfo, NotifierType::OVERRIDE_CLIENT) {}

    virtual ~OverrideProcessInfoDeathNotifier() {}

    void onBinderDied() override;
};

// Encapsulate Resource List as vector of resources instead of map.
// Since the number of resource is very limited, maintaining it as
// std::vector helps with both performance and memory requiremnts.
struct ResourceList {
    // Add or Update an entry into ResourceList.
    // If a new entry is added, isNewEntry will be set to true upon return
    // returns true on successful update, false otherwise.
    bool add(const ::aidl::android::media::MediaResourceParcel& res, bool* isNewEntry = nullptr);

    // reduce the resource usage by subtracting the resource value.
    // If the resource value is 0 after reducing the resource usage,
    // that entry will be removed and removedEntryValue is set to the
    // value before it was removed upon return otherwise it will be set to -1.
    // returns true on successful removal of the resource, false otherwise.
    bool remove(const ::aidl::android::media::MediaResourceParcel& res,
                long* removedEntryValue = nullptr);

    // updates the resource usage by performing one of the following operations:
    //  - If the resource is already there:
    //    - If the new value is 0, remove the entry.
    //      Also, returns the removed entry through removedEntryValue (if valid)
    //    - Else update the resource value with the new value
    //    - return true
    //  - Else, add it as a new entry and return false.
    bool update(const ::aidl::android::media::MediaResourceParcel& res,
                long* removedEntryValue = nullptr);

    // Returns true if there aren't any resource entries.
    bool empty() const {
        return mResourceList.empty();
    }

    // Returns resource list as a non-modifiable vectors
    const std::vector<::aidl::android::media::MediaResourceParcel>& getResources() const {
        return mResourceList;
    }

    // Converts resource list into string format
    std::string toString() const;

    // Assign/Set a new values for ResourceList.
    // This will overwrite the earlier values, if there were any.
    void set(const std::vector<::aidl::android::media::MediaResourceParcel>& resourceList) {
        mResourceList = resourceList;
    }

    // BEGIN: Test only function
    // Check if two resource lists are the same.
    bool operator==(const ResourceList& rhs) const;

    // Add or Update an entry into ResourceList.
    void addOrUpdate(const ::aidl::android::media::MediaResourceParcel& res);
    // END: Test only function

private:
    std::vector<::aidl::android::media::MediaResourceParcel> mResourceList;
};

// Encapsulation for Resource Info, that contains
// - pid of the app
// - uid of the app
// - client id
// - name of the client (specifically for the codec)
// - the client associted with it
// - death notifier for the (above) client
// - binder handle of the client (e.g. IComponent for Codecs).
// - death notifier for the (above) binder handle
// - list of resources associated with it
// - A flag that marks whether this resource is pending to be removed.
// - priority (importance) of the client.
struct ResourceInfo {
    pid_t pid;
    uid_t uid;
    int64_t clientId;
    std::string name;
    std::shared_ptr<::aidl::android::media::IResourceManagerClient> client;
    std::shared_ptr<ClientLifecycleNotifier> deathNotifier = nullptr;
    ::ndk::SpAIBinder clientHandle = nullptr;
    std::shared_ptr<ClientLifecycleNotifier> handleDeathNotifier = nullptr;
    ResourceList resources;
    bool pendingRemoval{false};
    uint32_t importance = 0;
};

/*
 * Resource Reclaim request info that encapsulates
 *  - the calling/requesting process pid.
 *  - id of the client that made reclaim request.
 *  - the calling/requesting client's importance.
 *  - the list of resources requesting (to be reclaimed from others)
 */
struct ReclaimRequestInfo {
    int mCallingPid = -1;
    int64_t mClientId = 0;
    uint32_t mCallingClientImportance = 0;
    const std::vector<::aidl::android::media::MediaResourceParcel>& mResources;
};

/*
 * Resource request info that encapsulates
 *  - the calling/requesting process pid.
 *  - the calling/requesting client's id.
 *  - the resource requesting (to be reclaimed from others)
 */
struct ResourceRequestInfo {
    // pid of the calling/requesting process.
    int mCallingPid = -1;
    // id of the calling/requesting client.
    int64_t mClientId = 0;
    // resources requested.
    const ::aidl::android::media::MediaResourceParcel* mResource;
};

/*
 * Structure that defines the Client - a possible target to relcaim from.
 * This encapsulates pid, uid of the process and the client id
 * based on the reclaim policy.
 */
struct ClientInfo {
    // pid of the process.
    pid_t mPid = -1;
    // uid of the process.
    uid_t mUid = -1;
    // Client Id.
    int64_t mClientId = -1;
    ClientInfo(pid_t pid = -1, uid_t uid = -1, const int64_t& clientId = -1)
        : mPid(pid), mUid(uid), mClientId(clientId) {}
};

// Map of Resource information index through the client id.
typedef std::map<int64_t, ResourceInfo> ResourceInfos;

// Map of Resource information indexed through the process id.
typedef std::map<int, ResourceInfos> PidResourceInfosMap;

// templated function to stringify the given vector of items.
template <typename T>
String8 getString(const std::vector<T>& items) {
    String8 itemsStr;
    for (size_t i = 0; i < items.size(); ++i) {
        itemsStr.appendFormat("%s ", toString(items[i]).c_str());
    }
    return itemsStr;
}

// Bunch of utility functions that looks for a specific Resource.

//Check whether a given resource (of type and subtype) is found in given resource parcel.
bool hasResourceType(MediaResource::Type type, MediaResource::SubType subType,
                     const ::aidl::android::media::MediaResourceParcel& resource);

//Check whether a given resource (of type and subtype) is found in given resource list.
bool hasResourceType(MediaResource::Type type, MediaResource::SubType subType,
                     const ResourceList& resources);

//Check whether a given resource (of type and subtype) is found in given resource info list.
bool hasResourceType(MediaResource::Type type, MediaResource::SubType subType,
                     const ResourceInfos& infos);

// Return modifiable list of ResourceInfo for a given process (look up by pid)
// from the map of ResourceInfos.
ResourceInfos& getResourceInfosForEdit(int pid, PidResourceInfosMap& map);

// Return modifiable ResourceInfo for a given process (look up by pid)
// from the map of ResourceInfos.
// If the item is not in the map, create one and add it to the map.
ResourceInfo& getResourceInfoForEdit(
        const aidl::android::media::ClientInfoParcel& clientInfo,
        const std::shared_ptr<aidl::android::media::IResourceManagerClient>& client,
        ResourceInfos& infos);

// Merge resources from r2 into r1.
void mergeResources(::aidl::android::media::MediaResourceParcel& r1,
                    const ::aidl::android::media::MediaResourceParcel& r2);

/**
 * @brief Calculates the difference (delta) between two vectors of resources.
 *
 * This function subtracts the amount of each resource in resourcesWhat from the amount
 * of the matching resource in resourcesFrom.
 * Resources unique to resourcesFrom retain their amount.
 * Resources unique to resourcesWhat are included with a negated amount.
 *
 * @param resourcesFrom The base vector (Minuend).
 * @param resourcesWhat The vector to subtract (Subtrahend).
 * @return std::vector<MediaResourceParcel> The resultant vector containing the difference (Delta).
 */
std::vector<::aidl::android::media::MediaResourceParcel> calculateResourceDifference(
        const std::vector<::aidl::android::media::MediaResourceParcel>& resourcesFrom,
        const std::vector<::aidl::android::media::MediaResourceParcel>& resourcesWhat);

// To notify the media_resource_monitor about the resource being granted.
void notifyResourceGranted(
        int pid,
        const std::vector<::aidl::android::media::MediaResourceParcel>& resources);

/**
 * Converts vector of MediaResourceParcel into string with list of (ID, Value) pair.
 * The converted string format is as below:
 * { [ID_1 : Value_1] [ID_2 : Value_2] ... [ID_n : Value_n]}
 * eg. { [4096 : 92] [4097 : 127] [4098 : 118] [4099 : 114] [4100 : 87] }
 *
 * And also to limit the size of the converted string, it only includes first
 * "maxElements" from the input vector.
 * This limit is enforces to ensure that the size of the string format has a limit.
 * For example: Since this can be passed to Metric Atom, which should be less than 4KB.
 * Also, this is logged through ALOGX too.
 */
constexpr size_t kMaxElements = 50;

std::string toString(const std::vector<::aidl::android::media::MediaResourceParcel>& resources,
                     size_t maxElements = kMaxElements);

} // namespace android

#endif //ANDROID_MEDIA_RESOURCEMANAGERSERVICEUTILS_H_
