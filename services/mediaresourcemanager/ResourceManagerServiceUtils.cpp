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
#define LOG_TAG "ResourceManagerServiceUtils"
#include <utils/Log.h>

#include <binder/IServiceManager.h>

#include <android/binder_libbinder.h>
#include <android_media_codec.h>
#include "IMediaResourceMonitor.h"
#include "ResourceManagerService.h"
#include "ResourceManagerServiceUtils.h"

namespace android {

bool ResourceList::add(const MediaResourceParcel& res, bool* isNewEntry) {
    // See if it's an existing entry, if so, merge it.
    for (MediaResourceParcel& item : mResourceList) {
        if (item.type == res.type && item.subType == res.subType && item.id == res.id) {
            // We already have an item. Merge them and return
            mergeResources(item, res);
            return true;
        }
    }

    // Since we have't found this resource yet, it is a new entry.
    // We can't init a new entry with negative value, although it's allowed
    // to merge in negative values after the initial add.
    if (res.value <= 0) {
        ALOGW("Ignoring request to add new resource entry with value <= 0");
        return false;
    }
    if (isNewEntry) {
        *isNewEntry = true;
    }
    mResourceList.push_back(res);
    return true;
}

void ResourceList::addOrUpdate(const MediaResourceParcel& res) {
    // See if it's an existing entry, just update the value.
    for (MediaResourceParcel& item : mResourceList) {
        if (item.type == res.type && item.subType == res.subType && item.id == res.id) {
            item.value = res.value;
            return;
        }
    }

    // Add the new entry.
    mResourceList.push_back(res);
}

bool ResourceList::remove(const MediaResourceParcel& res, long* removedEntryValue) {
    // Make sure we have an entry for this resource.
    for (std::vector<MediaResourceParcel>::iterator it = mResourceList.begin();
         it != mResourceList.end(); it++) {
        if (it->type == res.type && it->subType == res.subType && it->id == res.id) {
            if (it->value > res.value) {
                // Subtract the resource value by given value.
                it->value -= res.value;
            } else {
                // This entry will be removed.
                if (removedEntryValue) {
                    *removedEntryValue = it->value;
                }
                mResourceList.erase(it);
            }
            return true;
        }
    }

    // No such entry.
    return false;
}

bool ResourceList::update(const MediaResourceParcel& res, long* removedEntryValue) {
    for (std::vector<MediaResourceParcel>::iterator it = mResourceList.begin();
         it != mResourceList.end(); it++) {
        if (it->type == res.type && it->subType == res.subType && it->id == res.id) {
            if (res.value == 0) {
                // This entry will be removed.
                if (removedEntryValue) {
                    *removedEntryValue = it->value;
                }
                mResourceList.erase(it);
            } else {
                // Update the new value.
                it->value = res.value;
            }
            return true;
        }
    }

    // Add the new entry.
    mResourceList.push_back(res);
    return false;
}

std::string ResourceList::toString() const {
    std::string str;
    for (const ::aidl::android::media::MediaResourceParcel& res : mResourceList) {
        str.append(android::toString(res).c_str());
        str.append("\n");
    }

    return str;
}

bool ResourceList::operator==(const ResourceList& rhs) const {
    // Make sure the size is the same.
    if (mResourceList.size() != rhs.mResourceList.size()) {
        return false;
    }

    // Create a set from this object and check for the items from the rhs.
    std::set<::aidl::android::media::MediaResourceParcel> lhs(
            mResourceList.begin(), mResourceList.end());
    for (const ::aidl::android::media::MediaResourceParcel& res : rhs.mResourceList) {
        if (lhs.find(res) == lhs.end()) {
            return false;
        }
    }
    return true;
}

// Bunch of utility functions that looks for a specific Resource.
// Check whether a given resource (of type and subtype) is found in given resource parcel.
bool hasResourceType(MediaResource::Type type, MediaResource::SubType subType,
                     const MediaResourceParcel& resource) {
    if (type != resource.type) {
      return false;
    }
    switch (type) {
    // Codec subtypes (e.g. video vs. audio and hw vs. sw) are each considered separate resources,
    // so compare the subtypes as well.
    case MediaResource::Type::kSecureCodec:
    case MediaResource::Type::kNonSecureCodec:
        if (resource.subType == subType) {
            return true;
        }
        break;
    // Non-codec resources are not segregated by the subtype (e.g. video vs. audio).
    default:
        return true;
    }
    return false;
}

// Check whether a given resource (of type and subtype) is found in given resource list.
bool hasResourceType(MediaResource::Type type, MediaResource::SubType subType,
                     const ResourceList& resources) {
    for (const MediaResourceParcel& res : resources.getResources()) {
        if (hasResourceType(type, subType, res)) {
            return true;
        }
    }
    return false;
}

// Check whether a given resource (of type and subtype) is found in given resource info list.
bool hasResourceType(MediaResource::Type type, MediaResource::SubType subType,
                     const ResourceInfos& infos) {
    for (const auto& [id, info] : infos) {
        if (hasResourceType(type, subType, info.resources)) {
            return true;
        }
    }
    return false;
}

ResourceInfos& getResourceInfosForEdit(int pid, PidResourceInfosMap& map) {
    PidResourceInfosMap::iterator found = map.find(pid);
    if (found == map.end()) {
        // new pid
        ResourceInfos infosForPid;
        auto [it, inserted] = map.emplace(pid, infosForPid);
        found = it;
    }

    return found->second;
}

// Return modifiable ResourceInfo for a given client (look up by client id)
// from the map of ResourceInfos.
// If the item is not in the map, create one and add it to the map.
ResourceInfo& getResourceInfoForEdit(const ClientInfoParcel& clientInfo,
                                     const std::shared_ptr<IResourceManagerClient>& client,
                                     ResourceInfos& infos) {
    ResourceInfos::iterator found = infos.find(clientInfo.id);
    if (found == infos.end()) {
        ResourceInfo info{.pid = clientInfo.pid,
                          .uid = static_cast<uid_t>(clientInfo.uid),
                          .clientId = clientInfo.id,
                          .name = clientInfo.name.empty()? "<unknown client>" : clientInfo.name,
                          .client = client,
                          .deathNotifier = nullptr,
                          .handleDeathNotifier = nullptr,
                          .pendingRemoval = false,
                          .importance = static_cast<uint32_t>(std::max(0, clientInfo.importance))};
        auto [it, inserted] = infos.emplace(clientInfo.id, info);
        found = it;
    }

    return found->second;
}

// Merge resources from r2 into r1.
void mergeResources(MediaResourceParcel& r1, const MediaResourceParcel& r2) {
    // The resource entry on record is maintained to be in [0,INT64_MAX].
    // Clamp if merging in the new resource value causes it to go out of bound.
    // Note that the new resource value could be negative, eg.DrmSession, the
    // value goes lower when the session is used more often. During reclaim
    // the session with the highest value (lowest usage) would be closed.
    if (r2.value < INT64_MAX - r1.value) {
        r1.value += r2.value;
        if (r1.value < 0) {
            r1.value = 0;
        }
    } else {
        r1.value = INT64_MAX;
    }
}

std::vector<MediaResourceParcel> calculateResourceDifference(
        const std::vector<MediaResourceParcel>& resourcesFrom,
        const std::vector<MediaResourceParcel>& resourcesWhat) {
    // deltaResources = resourcesFrom - resourcesWhat
    std::map<MediaResourceType, MediaResourceParcel> differenceMap;

    // Populate the map with resources from the base vector (resourcesFrom)
    for (const MediaResourceParcel& res : resourcesFrom) {
        differenceMap[res.type] = res;
    }

    // Subtract the amounts from the second vector (resourcesWhat)
    for (const MediaResourceParcel& res : resourcesWhat) {
        // If the resource exists, subtract the amount.
        // If the resource is new (unique to resourcesWhat), a negative value will be inserted.
        differenceMap[res.type].type = res.type;
        differenceMap[res.type].value -= res.value;
    }

    // Map to vector
    std::vector<MediaResourceParcel> deltaResources;
    deltaResources.reserve(differenceMap.size());
    for (const auto& pair : differenceMap) {
        deltaResources.push_back(pair.second);
    }

    return deltaResources;
}

///////////////////////////////////////////////////////////////////////
////////////// ClientLifecycleNotifier implementation   ///////////////
///////////////////////////////////////////////////////////////////////

class ClientLifecycleNotifier::FrozenStateChangeCallbackBridge :
    public android::IBinder::FrozenStateChangeCallback {
public:
    explicit FrozenStateChangeCallbackBridge(const std::weak_ptr<ClientLifecycleNotifier>& notifier)
        : mNotifier(notifier) {}

    void onStateChanged(const wp<IBinder>& who, State state) override {
        std::shared_ptr<ClientLifecycleNotifier> thiz = mNotifier.lock();
        if (thiz != nullptr) {
            android::sp<android::IBinder> binder = thiz->getIBinder();
            // Defensive check: Ensure that this callback is intended for us.
            if (binder != who.promote()) {
                ALOGW("ClientLifecycleNotifier: binder mismatch!");
                return;
            }
            switch (state) {
            case State::FROZEN:
                // Signal the frozen state change.
                thiz->onBinderFrozen();
                break;
            case State::UNFROZEN:
                // Signal the unfrozen state change.
                thiz->onBinderUnfrozen();
                break;
            }
        }
    }

private:
    std::weak_ptr<ClientLifecycleNotifier> mNotifier;
};

ClientLifecycleNotifier::ClientLifecycleNotifier(
        const ::ndk::SpAIBinder& binder,
        const std::weak_ptr<ResourceManagerService>& service,
        const ClientInfoParcel& clientInfo,
        NotifierType type)
    : mBinder(binder), mService(service), mClientInfo(clientInfo), mType(type),
      mCookie(nullptr),
      mDeathRecipient(::ndk::ScopedAIBinder_DeathRecipient(
                      AIBinder_DeathRecipient_new(BinderDiedCallback))) {
    // Setting callback notification when DeathRecipient gets deleted.
    AIBinder_DeathRecipient_setOnUnlinked(mDeathRecipient.get(), BinderUnlinkedCallback);
}

ClientLifecycleNotifier::~ClientLifecycleNotifier() {
    unlink();
}

//static
void ClientLifecycleNotifier::BinderUnlinkedCallback(void* cookie) {
    CookieContext* context = reinterpret_cast<CookieContext*>(cookie);
    // Since we don't need the context anymore, we are deleting it now.
    delete context;
}

//static
void ClientLifecycleNotifier::BinderDiedCallback(void* cookie) {
    CookieContext* context = reinterpret_cast<CookieContext*>(cookie);

    // Validate the context and check if the ClientLifecycleNotifier object is still in scope.
    if (context != nullptr) {
        std::shared_ptr<ClientLifecycleNotifier> thiz = context->mNotifier.lock();
        if (thiz != nullptr) {
            thiz->onBinderDied();
        } else {
            ALOGI("ClientLifecycleNotifier is out of scope already");
        }
    }
}

void ClientLifecycleNotifier::onBinderDied() {
    // Don't check for pid validity since we know it's already dead.
    std::shared_ptr<ResourceManagerService> service = mService.lock();
    if (service == nullptr) {
        ALOGW("ResourceManagerService is dead as well.");
        return;
    }

    service->overridePid(mClientInfo.pid, -1);
    // thiz is freed in the call below, so it must be last call referring thiz
    service->removeResource(mClientInfo, false /*checkValid*/);
}

void ClientLifecycleNotifier::onBinderFrozen() {
    std::shared_ptr<ResourceManagerService> service = mService.lock();
    if (service != nullptr) {
        service->onProcessFrozen(mClientInfo.pid, mClientInfo.uid);
    }
}

void ClientLifecycleNotifier::onBinderUnfrozen() {
    std::shared_ptr<ResourceManagerService> service = mService.lock();
    if (service != nullptr) {
        service->onProcessUnfrozen(mClientInfo.pid, mClientInfo.uid);
    }
}

void ClientLifecycleNotifier::link() {
    // Create the context that is passed as cookie to the binder death notification.
    // The context gets deleted at BinderUnlinkedCallback.
    mCookie = new CookieContext{.mNotifier = weak_from_this()};
    // Register for the callbacks by linking to death notification.
    AIBinder_linkToDeath(mBinder.get(), mDeathRecipient.get(), mCookie);

    // Register for frozen state change callback only for Client.
    if (android::media::codec::reclaim_resources_on_process_frozen()
        && (mType == NotifierType::CLIENT || mType == NotifierType::OVERRIDE_CLIENT)) {
        mFrozenCallback = android::sp<FrozenStateChangeCallbackBridge>::make(weak_from_this());
        android::sp<android::IBinder> platformBinder = getIBinder();
        if (platformBinder != nullptr && mFrozenCallback != nullptr) {
            (void)platformBinder->addFrozenStateChangeCallback(mFrozenCallback);
        } else {
            mFrozenCallback = nullptr;
        }
    }
}

void ClientLifecycleNotifier::unlink() {
    if (mBinder != nullptr) {
        // Unlink from the death notification.
        AIBinder_unlinkToDeath(mBinder.get(), mDeathRecipient.get(), mCookie);

        // Unlink from the frozen state change callback only for Client.
        if (mFrozenCallback != nullptr) {
            android::sp<android::IBinder> platformBinder = getIBinder();
            if (platformBinder != nullptr) {
                (void)platformBinder->removeFrozenStateChangeCallback(mFrozenCallback);
            }
            mFrozenCallback = nullptr;
        }
        mBinder = nullptr;
    }
}

void OverrideProcessInfoDeathNotifier::onBinderDied() {
    // Don't check for pid validity since we know it's already dead.
    std::shared_ptr<ResourceManagerService> service = mService.lock();
    if (service == nullptr) {
        ALOGW("ResourceManagerService is dead as well.");
        return;
    }

    service->removeProcessInfoOverride(mClientInfo.pid);
}

std::shared_ptr<ClientLifecycleNotifier> ClientLifecycleNotifier::Create(
    const ::ndk::SpAIBinder& binder,
    const std::weak_ptr<ResourceManagerService>& service,
    const ClientInfoParcel& clientInfo,
    NotifierType type) {
    std::shared_ptr<ClientLifecycleNotifier> notifier = nullptr;
    if (type == NotifierType::OVERRIDE_CLIENT) {
        notifier = std::make_shared<OverrideProcessInfoDeathNotifier>(
            binder, service, clientInfo);
    } else {
        notifier = std::make_shared<ClientLifecycleNotifier>(
            binder, service, clientInfo, type);
    }

    if (notifier) {
        notifier->link();
    }

    return notifier;
}

void notifyResourceGranted(int pid, const std::vector<MediaResourceParcel>& resources) {
    static const char* const kServiceName = "media_resource_monitor";
    sp<IBinder> binder = defaultServiceManager()->checkService(String16(kServiceName));
    if (binder != NULL) {
        sp<IMediaResourceMonitor> service = interface_cast<IMediaResourceMonitor>(binder);
        for (size_t i = 0; i < resources.size(); ++i) {
            switch (resources[i].subType) {
                case MediaResource::SubType::kHwAudioCodec:
                case MediaResource::SubType::kSwAudioCodec:
                    service->notifyResourceGranted(pid, IMediaResourceMonitor::TYPE_AUDIO_CODEC);
                    break;
                case MediaResource::SubType::kHwVideoCodec:
                case MediaResource::SubType::kSwVideoCodec:
                    service->notifyResourceGranted(pid, IMediaResourceMonitor::TYPE_VIDEO_CODEC);
                    break;
                case MediaResource::SubType::kHwImageCodec:
                case MediaResource::SubType::kSwImageCodec:
                    service->notifyResourceGranted(pid, IMediaResourceMonitor::TYPE_IMAGE_CODEC);
                    break;
                case MediaResource::SubType::kUnspecifiedSubType:
                    break;
            }
        }
    }
}

std::string toString(const std::vector<MediaResourceParcel>& resources, size_t maxElements) {
    std::ostringstream logMsg;
    // To track number of resources are being converted to string.
    // Once this exceeds maxElements, we stop Stringifying to limit the size of the output.
    size_t items = 1;

    logMsg << "{";
    for (const MediaResourceParcel& res : resources) {
        logMsg << " [" << static_cast<int>(res.type) << " : " << res.value << "]";
        if (++items > maxElements) {
            break;
        }
    }
    logMsg << " }";

    return logMsg.str();
}

} // namespace android
