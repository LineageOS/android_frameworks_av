/*
 * Copyright (C) 2016 The Android Open Source Project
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

#define LOG_TAG "mediametrics"
//#define LOG_NDEBUG 0
#include <utils/Log.h>

#include "MediaMetricsService.h"

#include <android/binder_manager.h>
#include <android/binder_process.h>

// we want to limit just how much space this process consumes. Our problem is
// that this uses the limitProcessMemory() routine, which is platform-only, making
// it unavailable we we compile this using the NDK for movement to our mainline module.
// limitProcessMemory() comes from frameworks/av/media/utils/
// and depends on (platform-only) bionic/libc/platform/bionic/malloc.h
//
// we wrapped the relevant pieces with this #if CAN_USE_LIMITPROCESSMEMORY to simplify
// finding all the places that need to change if/when a replacement is found.
//
// TODO: find an NDK-compatible replacement or lobby to enable the function for NDK.

#define CAN_USE_LIMITPROCESSMEMORY 0

#if CAN_USE_LIMITPROCESSMEMORY
#include <mediautils/LimitProcessMemory.h>
#endif

int main(int argc __unused, char **argv)
{
    using namespace android; // NOLINT (clang-tidy)

#if CAN_USE_LIMITPROCESSMEMORY
    limitProcessMemory(
        "media.metrics.maxmem", /* property that defines limit */
        (size_t)128 * (1 << 20), /* SIZE_MAX, upper limit in bytes */
        10 /* upper limit as percentage of physical RAM */);

#endif

    signal(SIGPIPE, SIG_IGN);

    // to match the service name
    // we're replacing "/system/bin/mediametrics" with "media.metrics"
    // we add a ".", but discard the path components: we finish with a shorter string
    const size_t origSize = strlen(argv[0]) + 1; // include null termination.
    strlcpy(argv[0], MediaMetricsService::kServiceName, origSize);

    // ABinderProcess_setThreadPoolMaxThreadCount(8);
    ABinderProcess_startThreadPool();

    auto myServicep = ndk::SharedRefBase::make<MediaMetricsService>();
    binder_exception_t err = AServiceManager_addService(
                    myServicep->asBinder().get(), MediaMetricsService::kServiceName);
    if (err != 0) {
        ALOGE("AServiceManager_addService(%s) returned %d",
              MediaMetricsService::kServiceName, err);
        return EXIT_FAILURE;
    }

    // and, finally, we go off to be part of the threadpool
    ABinderProcess_joinThreadPool();

    return EXIT_SUCCESS;
}
