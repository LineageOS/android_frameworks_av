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

#define LOG_TAG "mediametrics::Item-Serialization"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/endian.h>
#include <sys/types.h>

#include <android/binder_parcel.h>
#include <android/binder_parcel_utils.h>
#include <cutils/multiuser.h>
#include <cutils/properties.h>
#include <utils/Errors.h>
#include <utils/Log.h>
#include <utils/threads.h>

#include <binder/IServiceManager.h>
#include <media/MediaMetricsItem.h>
#include <private/android_filesystem_config.h>

namespace android::mediametrics {

// stubs to simplify interacting with AParcel_* routines

// a simpler interface to manage strings
static binder_status_t local_AParcel_readString(const AParcel* parcel, std::string* str) {
    void* stringData = static_cast<void*>(str);
    return AParcel_readString(parcel, stringData, ndk::AParcel_stdStringAllocator);
}


// Unpack the serialized things from binder calls
//

status_t mediametrics::Item::readFromAParcel(AParcel *data)
{
    int32_t version;
    status_t status = AParcel_readInt32(data, &version);
    if (status != STATUS_OK) return status;

    switch (version) {
    case 0:
      return readFromAParcel0(data);
    default:
      ALOGE("%s: unsupported parcel version: %d", __func__, version);
      return INVALID_OPERATION;
    }
}

status_t mediametrics::Item::readFromAParcel0(const AParcel *data)
{
    binder_status_t status;
    status = local_AParcel_readString(data, &mKey);
    if (status != STATUS_OK) return status;

    int32_t pid, uid;
    status = AParcel_readInt32(data, &pid);
    if (status != STATUS_OK) return status;
    status = AParcel_readInt32(data, &uid);
    if (status != STATUS_OK) return status;
    mPid = (pid_t)pid;
    mUid = (uid_t)uid;

    status = local_AParcel_readString(data, &mPkgName);
    if (status != STATUS_OK) return status;

    int32_t count;
    int64_t version, timestamp;
    status = AParcel_readInt64(data, &version);
    if (status != STATUS_OK) return status;
    status = AParcel_readInt64(data, &timestamp);
    if (status != STATUS_OK) return status;
    status = AParcel_readInt32(data, &count);
    if (status != STATUS_OK) return status;

    if (count < 0) return BAD_VALUE;
    mPkgVersionCode = version;
    mTimestamp = timestamp;
    for (int i = 0; i < count; i++) {
        Prop prop;
        status_t status = prop.readFromAParcel(data);
        if (status != NO_ERROR) return status;
        mProps[prop.getName()] = std::move(prop);
    }
    return NO_ERROR;
}

status_t mediametrics::Item::Prop::readFromAParcel(const AParcel *data)
{
    binder_status_t status;
    std::string key;
    status = local_AParcel_readString(data, &key);
    if (status != STATUS_OK) return status;

    int32_t type;
    status = AParcel_readInt32(data, &type);
    if (status != STATUS_OK) return status;
    switch (type) {
    case mediametrics::kTypeInt32: {
        int32_t value;
        status = AParcel_readInt32(data, &value);
        if (status != NO_ERROR) return status;
        mElem = value;
    } break;
    case mediametrics::kTypeInt64: {
        int64_t value;
        status = AParcel_readInt64(data, &value);
        if (status != NO_ERROR) return status;
        mElem = value;
    } break;
    case mediametrics::kTypeDouble: {
        double value;
        status = AParcel_readDouble(data, &value);
        if (status != NO_ERROR) return status;
        mElem = value;
    } break;
    case mediametrics::kTypeCString: {
        std::string s;
        status = local_AParcel_readString(data, &s);
        if (status != STATUS_OK) return status;
        mElem = s;
    } break;
    case mediametrics::kTypeRate: {
        std::pair<int64_t, int64_t> rate;
        status = AParcel_readInt64(data, &rate.first);
        if (status != NO_ERROR) return status;
        status = AParcel_readInt64(data, &rate.second);
        if (status != NO_ERROR) return status;
        mElem = rate;
    } break;
    case mediametrics::kTypeNone: {
        mElem = std::monostate{};
    } break;
    default:
        ALOGE("%s: reading bad item type: %d", __func__, type);
        return BAD_VALUE;
    }
    setName(key);
    return NO_ERROR;
}

status_t mediametrics::Item::writeToAParcel(AParcel *data) const {
    binder_status_t status;
    if (data == nullptr) return BAD_VALUE;

    const int32_t version = 0;
    status = AParcel_writeInt32(data, version);
    if (status != NO_ERROR) return status;

    switch (version) {
    case 0:
      return writeToAParcel0(data);
    default:
      ALOGE("%s: unsupported parcel version: %d", __func__, version);
      return INVALID_OPERATION;
    }
}

// serialize into the parcel
//

status_t mediametrics::Item::writeToAParcel0(AParcel *data) const {
    binder_status_t status =
        AParcel_writeString(data, mKey.c_str(), mKey.length())   // w/o null
        ?: AParcel_writeInt32(data, mPid)
        ?: AParcel_writeInt32(data, mUid)
        ?: AParcel_writeString(data, mPkgName.c_str(), mPkgName.length())   // w/o null
        ?: AParcel_writeInt64(data, mPkgVersionCode)
        ?: AParcel_writeInt64(data, mTimestamp);
    if (status != NO_ERROR) return status;

    AParcel_writeInt32(data, (int32_t)mProps.size());
    for (auto &prop : *this) {
                // these are templated below
        status = prop.writeToAParcel(data);
        if (status != NO_ERROR) return status;
    }
    return NO_ERROR;
}

// templated methods for writing the typed-properties into the parcel
//

template <> // static
status_t BaseItem::writeToAParcel(std::string_view name, const int32_t& value, AParcel *parcel) {
        return AParcel_writeString(parcel, name.data(), name.length())
               ?: AParcel_writeInt32(parcel, get_type_of<int32_t>::value)
               ?: AParcel_writeInt32(parcel, value);
}
template <> // static
status_t BaseItem::writeToAParcel(std::string_view name, const int64_t& value, AParcel *parcel) {
        return AParcel_writeString(parcel, name.data(), name.length())
               ?: AParcel_writeInt32(parcel, get_type_of<int64_t>::value)
               ?: AParcel_writeInt64(parcel, value);
}
template <> // static
status_t BaseItem::writeToAParcel(std::string_view name, const double& value, AParcel *parcel) {
        return AParcel_writeString(parcel, name.data(), name.length())
               ?: AParcel_writeInt32(parcel, get_type_of<double>::value)
               ?: AParcel_writeDouble(parcel, value);
}
template <>  // static
status_t BaseItem::writeToAParcel(std::string_view name, const std::pair<int64_t, int64_t>& value,
                           AParcel* parcel) {
        return AParcel_writeString(parcel, name.data(), name.length())
               ?: AParcel_writeInt32(parcel, get_type_of< std::pair<int64_t, int64_t>>::value)
               ?: AParcel_writeInt64(parcel, value.first)
               ?: AParcel_writeInt64(parcel, value.second);
}
template <> // static
status_t BaseItem::writeToAParcel(std::string_view name, const std::string& value,
                                  AParcel *parcel) {
        return AParcel_writeString(parcel, name.data(), name.length())
               ?: AParcel_writeInt32(parcel, get_type_of<std::string>::value)
               ?: AParcel_writeString(parcel, value.data(), value.length());
}
template <> // static
status_t BaseItem::writeToAParcel(std::string_view name, const std::monostate&, AParcel *parcel) {
        return AParcel_writeString(parcel, name.data(), name.length())
               ?: AParcel_writeInt32(parcel, get_type_of<std::monostate>::value);
}

} // namespace android::mediametrics
