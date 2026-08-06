/*
 * Copyright 2026, The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// #define LOG_NDEBUG 0
#define LOG_TAG "MediaMetricsAParcel"

#include <android/binder_auto_utils.h>
#include <android/binder_parcel.h>
#include <android/binder_parcel_platform.h>
#include <binder/Parcel.h>
#include <media/stagefright/MediaMetricsAParcel.h>

namespace android::mediametrics {

// This knows that the payload in parcel and aparcel are the same layout
// it's the book keeping around them that is problematic.
// so we'll just make a copy of the payload

status_t MediaMetricsToParcel(Item *item, Parcel *parcel) {
    status_t status;

    if (item == nullptr) return BAD_VALUE;
    if (parcel == nullptr) return BAD_VALUE;

    // create an empty aparcel and inject the metrics data
    ::ndk::ScopedAParcel aParcel(AParcel_create());
    item->writeToAParcel(aParcel.get());

    // now copy that data into the desired destination parcel
    const int32_t srcSize = AParcel_getDataSize(aParcel.get());
    if (srcSize < 0) {
        ALOGE("%s: failed to get size of generated aparcel", __func__);
        return BAD_VALUE;
    }

    // we use an intemediary buffer, to stay 100% api-based and
    // avoid any complications from reaching around Parcel's interface
    std::vector<uint8_t> srcData(static_cast<size_t>(srcSize));
    status = AParcel_marshal(aParcel.get(), srcData.data(), 0, srcSize);
    if (status != OK) {
        ALOGE("%s: failed to get data from aparcel", __func__);
        return UNKNOWN_ERROR;
    }

    // and copy our intermediate buffer into the outbound parcel
    status = parcel->write(srcData.data(), srcData.size());
    if (status != OK) {
        ALOGE("%s: failed to copy data to destination parcel", __func__);
        return UNKNOWN_ERROR;
    }

    return OK;
}

status_t MediaMetricsFromParcel(Item *item, Parcel *parcel) {
    status_t status;

    if (item == nullptr) return BAD_VALUE;
    if (parcel == nullptr) return BAD_VALUE;

    // create an AParcel, load it from the Parcel
    ::ndk::ScopedAParcel aParcel(AParcel_create());

    // copy the data into an AParcel that our parsing routines understand
    const int32_t inSize = parcel->dataAvail();
    if (inSize < 0) {
        ALOGE("%s: failed to get data size of incoming parcel", __func__);
        return BAD_VALUE;
    }

    std::vector<uint8_t> inData(static_cast<size_t>(inSize));
    status = parcel->read(inData.data(), inSize);
    if (status != OK) {
        ALOGE("%s: failed to get data from aParcel", __func__);
        return UNKNOWN_ERROR;
    }

    // stuff it into our AParcel, remembering where it starts
    int32_t startPosition = AParcel_getDataPosition(aParcel.get());
    status = AParcel_unmarshal(aParcel.get(), inData.data(), inSize);
    if (status != OK) {
        ALOGE("%s: failed to put data into aParcel", __func__);
        return UNKNOWN_ERROR;
    }

    // reset the position within our temporary AParcel
    AParcel_setDataPosition(aParcel.get(), startPosition);

    // parse it out
    status = item->readFromAParcel(aParcel.get());

    return status;
}

}  // namespace android::mediametrics
