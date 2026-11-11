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

#include <string.h>

#include <map>
#include <string>

#include <cutils/properties.h>
#include <gtest/gtest.h>
#include <media/CharacterEncodingDetector.h>

namespace android {

using Tags = std::map<std::string, std::string>;

class CharacterEncodingDetectorTest : public testing::Test {
  protected:
    void SetUp() override {
        char locale[PROPERTY_VALUE_MAX] = "";
        property_get("persist.sys.locale", locale, "");
        if (!strncmp(locale, "th", 2)) {
            GTEST_SKIP() << "Thai uses a locale fallback encoding";
        }
    }

    static Tags convert(const Tags& tags) {
        CharacterEncodingDetector detector;
        for (const auto& [name, value] : tags) {
            detector.addTag(name.c_str(), value.c_str());
        }
        detector.detectAndConvert();

        Tags result;
        for (size_t i = 0; i < detector.size(); i++) {
            const char* name;
            const char* value;
            if (detector.getTag(i, &name, &value) == OK) {
                result[name] = value;
            }
        }
        return result;
    }
};

TEST_F(CharacterEncodingDetectorTest, KeepsUtf8) {
    // ICU ranks windows-1250 above UTF-8 for this title.
    const Tags polish = {{"title", "Miejsce przyjęcie"}, {"artist", "Artist"}, {"album", "Album"}};
    EXPECT_EQ(polish, convert(polish));

    const Tags japanese = {{"title", "夜空"}, {"artist", "宇多田"}};
    EXPECT_EQ(japanese, convert(japanese));
}

TEST_F(CharacterEncodingDetectorTest, ConvertsLegacySingleByte) {
    const Tags latin1 = {{"title", "Hyperballad"}, {"artist", "Bj\xf6rk"}, {"album", "Post"}};
    const Tags expected = {{"title", "Hyperballad"}, {"artist", "Björk"}, {"album", "Post"}};
    EXPECT_EQ(expected, convert(latin1));
}

TEST_F(CharacterEncodingDetectorTest, KeepsUtf8NextToLegacySingleByte) {
    const Tags mixed = {
            {"title", "Miejsce przyjęcie"}, {"artist", "Various"}, {"album", "Caf\xe9 del Mar"}};
    const Tags expected = {
            {"title", "Miejsce przyjęcie"}, {"artist", "Various"}, {"album", "Café del Mar"}};
    EXPECT_EQ(expected, convert(mixed));
}

TEST_F(CharacterEncodingDetectorTest, ConvertsGbkThatIsValidUtf8) {
    // The title is also well-formed UTF-8, but the other tags are not.
    const Tags gbk = {{"title", "\xd2\xb9"},
                      {"artist", "\xd6\xdc\xbd\xdc\xc2\xd7"},
                      {"album", "\xd2\xb9\xbf\xd5"}};
    const Tags expected = {{"title", "夜"}, {"artist", "周杰伦"}, {"album", "夜空"}};
    EXPECT_EQ(expected, convert(gbk));
}

}  // namespace android
