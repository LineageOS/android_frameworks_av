/*
 * Copyright (C) 2026 The Android Open Source Project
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

#define LOG_TAG "mediametrics::getService"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include <mutex>

#include <binder/Parcel.h>
#include <cutils/multiuser.h>
#include <utils/Errors.h>
#include <utils/Log.h>
#include <utils/threads.h>

#include <aidl/android/media/BnMediaMetricsService.h> // for direct Binder access
#include <aidl/android/media/IMediaMetricsService.h>
#include <aidl/android/media/metrics/IMediaMetricsManager.h>
#include <aidl/android/media/metrics/StructuredItem.h>
#include <binder/IServiceManager.h>
#include <android/binder_manager.h>

#include <media/MediaMetricsItem.h>
#include <media/MediaMetricsInternal.h>
#include <private/android_filesystem_config.h>


// Max per-property string size before truncation in toString().
// Do not make too large, as this is used for dumpsys purposes.
//static constexpr size_t kMaxPropertyStringSize = 4096;

namespace android::mediametrics {

#define DEBUG_SERVICEACCESS     0
#define DEBUG_API               0
#define DEBUG_ALLOCATIONS       0

static std::mutex sServiceMutex;
static AIBinder_DeathRecipient *sServiceRecipient GUARDED_BY(sServiceMutex) = nullptr;
static AIBinder_DeathRecipient *sManagerRecipient GUARDED_BY(sServiceMutex) = nullptr;
[[clang::no_destroy]] static std::shared_ptr<IMediaMetricsService>
        sMediaMetricsService GUARDED_BY(sServiceMutex);
[[clang::no_destroy]] static std::shared_ptr<IMediaMetricsManager>
        sMediaMetricsManager GUARDED_BY(sServiceMutex);
static ::ndk::SpAIBinder sServiceBinder GUARDED_BY(sServiceMutex);
static ::ndk::SpAIBinder sManagerBinder GUARDED_BY(sServiceMutex);

// one of the services we're using has disappeared.
// clean the stale pointers, so we'll re-initialize everything on a subsequent call.
static void onBinderDied(void *cookie) {

    std::lock_guard _l(sServiceMutex);
    ALOGV("%s: onBinderDied()", __func__);
    if (cookie == &sServiceRecipient) {
        ALOGW("%s: mediametrics service disappeared", __func__);

        // only if an onUnlinked() didn't happen first
        if (sServiceBinder != nullptr) {
            AIBinder_unlinkToDeath(sServiceBinder.get(), sServiceRecipient,
                                   &sServiceRecipient);
        }

        // drop our (now stale) reference to the services;
        sMediaMetricsService.reset();

    } else if (cookie == &sManagerRecipient) {
        ALOGW("%s: mediametrics Managerservice disappeared", __func__);

        // only if an onUnlinked() didn't happen first
        if (sManagerBinder != nullptr) {
            AIBinder_unlinkToDeath(sManagerBinder.get(), sManagerRecipient,
                                   &sManagerRecipient);
        }

        // drop our (now stale) reference to the services;
        sMediaMetricsManager.reset();
    } else {
        ALOGW("%s: mediametrics onunlinked, unknown cookie", __func__);
    }

    // next metrics logging call will attempt to re-initialize the relevant pointer
    // (with appropriate fail-over if the service has not yet restarted)
}

// we've become unlinked from a service we use.
// We want almost the same behavior as on onBinderDied
//
static void onUnlinked(void *cookie) {
    std::lock_guard _l(sServiceMutex);
    ALOGV("%s: onUnlinked()", __func__);
    if (cookie == &sServiceRecipient) {
        ALOGW("%s: mediametrics service became unlinked", __func__);
        // drop our (now stale) references to the services;
        sMediaMetricsService.reset();

    } else if (cookie == &sManagerRecipient) {
        ALOGW("%s: mediametrics manager became unlinked", __func__);
        // drop our (now stale) references to the services;
        sMediaMetricsManager.reset();
    } else {
        ALOGW("%s: mediametrics onunlinked, unknown cookie", __func__);
    }
}


std::shared_ptr<IMediaMetricsService> getService() {
    static const char * const servicename = "media.metrics";
    static const bool enabled = BaseItem::isEnabled(); // singleton initialized

    if (enabled == false) {
        ALOGD_IF(DEBUG_SERVICEACCESS, "%s: disabled", __func__);
        return nullptr;
    }

    std::lock_guard _l(sServiceMutex);

    // think of remainingBindAttempts as telling us whether service == nullptr because
    // (1) we haven't tried to initialize it yet
    // (2) we've tried to initialize it, but failed.
    if (sMediaMetricsService == nullptr) {
        const char *badness = "";

        // checkService works as a replacement for getService()
        // checkService() is non-blocking, opening us for some busy-waiting
        // if the caller keeps retrying.
        ::ndk::SpAIBinder binder(AServiceManager_checkService(servicename));
        sServiceBinder = binder;

        if (binder == nullptr)  {
            badness = "did not find service";
        } else {
            sMediaMetricsService = IMediaMetricsService::fromBinder(binder);
            if (sServiceRecipient == nullptr) {
                sServiceRecipient = AIBinder_DeathRecipient_new(onBinderDied);
                if (__builtin_available(android 33, *)) {
                    AIBinder_DeathRecipient_setOnUnlinked(sServiceRecipient, onUnlinked);
                }
            }
            binder_status_t status = AIBinder_linkToDeath(binder.get(), sServiceRecipient,
                                                          &sServiceRecipient);
            if (status != NO_ERROR) {
                ALOGD("%s: Unable to establish linkToDeath", __func__);
                AIBinder_DeathRecipient_delete(sServiceRecipient);
                sServiceRecipient = nullptr;
            }
        }

        if (sMediaMetricsService == nullptr) {
            ALOGV_IF(DEBUG_SERVICEACCESS, "%s: unable to bind to service %s: %s",
                    __func__, servicename, badness);
        }
    }
    return sMediaMetricsService;
}

std::shared_ptr<IMediaMetricsManager> getMediaMetricsManager() {
    static const char * const servicename = "media_metrics";
    static const bool enabled = BaseItem::isEnabled(); // singleton initialized

    if (enabled == false) {
        ALOGD_IF(DEBUG_SERVICEACCESS, "%s: disabled", __func__);
        return nullptr;
    }

    std::lock_guard _l(sServiceMutex);

    // think of remainingBindAttempts as telling us whether service == nullptr because
    // (1) we haven't tried to initialize it yet
    // (2) we've tried to initialize it, but failed.
    if (sMediaMetricsManager == nullptr) {
        const char *badness = "";

        // checkService works as a replacement for getService()
        // checkService() is non-blocking, opening us for some busy-waiting
        // if the caller keeps retrying.
        ::ndk::SpAIBinder binder(AServiceManager_checkService(servicename));
        sManagerBinder = binder;

        if (binder == nullptr)  {
            badness = "did not find service";
        } else {
            sMediaMetricsManager = IMediaMetricsManager::fromBinder(binder);
            if (sManagerRecipient == nullptr) {
                sManagerRecipient = AIBinder_DeathRecipient_new(onBinderDied);
                if (__builtin_available(android 33, *)) {
                    AIBinder_DeathRecipient_setOnUnlinked(sManagerRecipient, onUnlinked);
                }
            }
            binder_status_t status = AIBinder_linkToDeath(binder.get(), sManagerRecipient,
                                                          &sManagerRecipient);
            if (status != NO_ERROR) {
                ALOGD("%s: Unable to establish linkToDeath", __func__);
                AIBinder_DeathRecipient_delete(sManagerRecipient);
                sManagerRecipient = nullptr;
            }
        }

        if (sMediaMetricsManager == nullptr) {
            ALOGV_IF(DEBUG_SERVICEACCESS, "%s: unable to bind to service %s: %s",
                    __func__, servicename, badness);
        }
    }
    return sMediaMetricsManager;
}

} // namespace android::mediametrics
