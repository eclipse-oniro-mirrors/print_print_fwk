/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>
#include <fstream>
#include <string>
#include <unistd.h>
#include "print_cups_ppd.h"
#include "print_json_util.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Print {
class PrintCupsPpdLangTest : public testing::Test {
protected:
    std::string CreateTempPpdFile(const std::string &content)
    {
        std::string tempPath = "/data/local/tmp/test_lang_" + std::to_string(getpid()) + ".ppd";
        std::ofstream file(tempPath);
        file << content;
        file.close();
        return tempPath;
    }

    void RemoveTempFile(const std::string &path)
    {
        if (!path.empty()) {
            unlink(path.c_str());
        }
    }

    Json::Value QueryOk(const std::string &ppdPath, const std::string &lang)
    {
        std::string resultJson;
        EXPECT_EQ(GetLocalizedStringsFromPpd(ppdPath, lang, resultJson), E_PRINT_NONE);
        Json::Value root;
        EXPECT_TRUE(PrintJsonUtil::Parse(resultJson, root));
        return root;
    }
};

static const Json::Value &FindAdvanceOption(const Json::Value &root, const std::string &keyword)
{
    for (const auto &entry : root["advanceOptions"]) {
        if (entry["keyword"].asString() == keyword) {
            return entry;
        }
    }
    static const Json::Value kNotFound;
    return kNotFound;
}

HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_LangTagEchoedVerbatim, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"en zh_CN\"\n") +
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*zh_CN.Finishing None/\u5f69\u8272: \"\"\n*CloseUI: Finishing\n" +
        "*OpenUI ColorModel: PickOne\n*OrderDependency: 25 AnySetup ColorModel\n"
        "*DefaultColorModel: RGB\n*ColorModel RGB/Color: \"\"\n"
        "*zh_CN.ColorModel RGB/\u5f69\u8272: \"\"\n*CloseUI: ColorModel\n";
    std::string ppdPath = CreateTempPpdFile(content);
    Json::Value root = QueryOk(ppdPath, "zh-Hans-CN");
    EXPECT_EQ(root["language"].asString(), "zh-Hans-CN");   // 回显调用方原文
    const Json::Value &fin = FindAdvanceOption(root, "Finishing");
    ASSERT_TRUE(fin.isMember("choice"));                     // 载体须为非 base 选项
    ASSERT_TRUE(fin["choice"].isMember("zh-Hans-CN"));       // 层键 = 原文，非归一形态
    EXPECT_EQ(fin["choice"]["zh-Hans-CN"]["None"].asString(), "\u5f69\u8272");
    EXPECT_FALSE(fin["choice"].isMember("zh_CN"));
    ASSERT_TRUE(root["ppdOptionTextMap"].isMember("ColorModel"));   // textMap 通道同规则：
    const Json::Value &tm = root["ppdOptionTextMap"]["ColorModel"];  // llCC 取词、原文落键
    ASSERT_TRUE(tm.isMember("zh-Hans-CN"));
    EXPECT_FALSE(tm.isMember("zh_CN"));
    RemoveTempFile(ppdPath);
}


HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_LangAttrCasingTolerance, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"ZH_CN\"\n") +
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*ZH_CN.Finishing None/\u5f02\u4f53\u8bd1: \"\"\n*CloseUI: Finishing\n";
    std::string ppdPath = CreateTempPpdFile(content);
    // 定位：大小写异常列表/前缀的回归守卫。属性名查找经 cups 大小写不敏感
    // 比较命中，框架不维护前缀映射；核心可判点为"键=原文"回显契约
    Json::Value root = QueryOk(ppdPath, "zh-CN");
    const Json::Value &fin = FindAdvanceOption(root, "Finishing");
    ASSERT_TRUE(fin.isMember("choice"));
    ASSERT_TRUE(fin["choice"].isMember("zh-CN"));
    EXPECT_EQ(fin["choice"]["zh-CN"]["None"].asString(), "\u5f02\u4f53\u8bd1");
    RemoveTempFile(ppdPath);
}


HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_LangAliasNotConverted, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"zh_TW\"\n") +
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*zh_TW.Finishing None/\u7e41\u9ad4: \"\"\n*CloseUI: Finishing\n";
    std::string ppdPath = CreateTempPpdFile(content);
    std::string resultJson;
    // 契约：框架不做跨语言别名推断，应用须按列表取值查询
    EXPECT_EQ(GetLocalizedStringsFromPpd(ppdPath, "zh-HK", resultJson), E_PRINT_INVALID_PARAMETER);
    Json::Value root = QueryOk(ppdPath, "zh_TW");
    const Json::Value &fin = FindAdvanceOption(root, "Finishing");
    ASSERT_TRUE(fin["choice"].isMember("zh_TW"));
    EXPECT_EQ(fin["choice"]["zh_TW"]["None"].asString(), "\u7e41\u9ad4");
    RemoveTempFile(ppdPath);
}


HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_BaseLanguageFallback, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"zh\"\n") +
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*zh.Finishing None/\u4e2d\u6587: \"\"\n*CloseUI: Finishing\n";
    std::string ppdPath = CreateTempPpdFile(content);
    Json::Value root = QueryOk(ppdPath, "zh_TW");   // 候选链退级命中 *zh. 笼统行
    const Json::Value &fin = FindAdvanceOption(root, "Finishing");
    ASSERT_TRUE(fin["choice"].isMember("zh_TW"));   // 键仍回显原文
    EXPECT_EQ(fin["choice"]["zh_TW"]["None"].asString(), "\u4e2d\u6587");
    std::string resultJson;
    EXPECT_EQ(GetLocalizedStringsFromPpd(ppdPath, "ja", resultJson), E_PRINT_INVALID_PARAMETER);
    RemoveTempFile(ppdPath);
}


HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_CupsBuiltinAliasPreserved, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"zh_HK\"\n") +
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*zh_TW.Finishing None/\u7e41\u9ad4\u503c: \"\"\n*CloseUI: Finishing\n";
    std::string ppdPath = CreateTempPpdFile(content);
    // 裁决：框架层不做别名推断；CUPS 查找函数内置的 zh_HK->zh_TW 历史兼容
    // 兜底作为三方库行为保留——错位 PPD 下列表语言可拿别名行译文，键仍为原文
    Json::Value root = QueryOk(ppdPath, "zh-HK");
    EXPECT_EQ(root["language"].asString(), "zh-HK");
    const Json::Value &fin = FindAdvanceOption(root, "Finishing");
    ASSERT_TRUE(fin["choice"].isMember("zh-HK"));
    EXPECT_EQ(fin["choice"]["zh-HK"]["None"].asString(), "\u7e41\u9ad4\u503c");
    RemoveTempFile(ppdPath);
}


HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_ExactPrefixWins, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"zh zh_CN\"\n") +
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*zh.Finishing None/\u7f29\u5199: \"\"\n"
        "*zh_CN.Finishing None/\u7cbe\u786e\u503c: \"\"\n*CloseUI: Finishing\n";
    std::string ppdPath = CreateTempPpdFile(content);
    Json::Value root = QueryOk(ppdPath, "zh-CN");   // 候选链 exact 优先于 base
    const Json::Value &fin = FindAdvanceOption(root, "Finishing");
    ASSERT_TRUE(fin["choice"].isMember("zh-CN"));
    EXPECT_EQ(fin["choice"]["zh-CN"]["None"].asString(), "\u7cbe\u786e\u503c");
    RemoveTempFile(ppdPath);
}


HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_MissTokenUnderRawKey, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"zh_CN\"\n") +
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*Finishing Edge/Edge: \"\"\n*Finishing Full/Full: \"\"\n"
        "*zh_CN.Finishing None/\u5b8c\u6210: \"\"\n"
        "*zh_CN.Finishing Edge/\u9f50\u8fb9: \"\"\n*CloseUI: Finishing\n";
    std::string ppdPath = CreateTempPpdFile(content);
    Json::Value root = QueryOk(ppdPath, "zh-Hans-CN");   // D6 交汇：原文键下 miss 空串占位
    const Json::Value &fin = FindAdvanceOption(root, "Finishing");
    const Json::Value &zh = fin["choice"]["zh-Hans-CN"];
    EXPECT_EQ(zh["None"].asString(), "\u5b8c\u6210");
    EXPECT_EQ(zh["Full"].asString(), "");                // 语言行缺失 token -> ""
    EXPECT_TRUE(zh.isMember("Edge"));
    EXPECT_EQ(fin["choice"]["default"].isMember("Full"), true);
    EXPECT_FALSE(fin["choice"].isMember("zh_CN"));       // 归一形态不落键
    RemoveTempFile(ppdPath);
}


HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_AttrPrefixNoiseRowsInert, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"zh_CN\"\n") +
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*Finishing Edge/EdgeTrim: \"\"\n"
        "*abc.Finishing X/x: \"\"\n*1x.Finishing Y/y: \"\"\n"
        "*ZH_CN.Finishing None/\u7532\u8bd1: \"\"\n"
        "*zh_CN.Finishing Edge/\u4e59\u8bd1: \"\"\n*CloseUI: Finishing\n";
    std::string ppdPath = CreateTempPpdFile(content);
    // non-language prefixes and malformed attrs are inert; vendor row casing
    // resolves through case-insensitive cups lookup (both spec rows hit)
    Json::Value root = QueryOk(ppdPath, "zh-CN");
    const Json::Value &fin = FindAdvanceOption(root, "Finishing");
    ASSERT_TRUE(fin["choice"].isMember("zh-CN"));
    EXPECT_EQ(fin["choice"]["zh-CN"]["None"].asString(), "\u7532\u8bd1");
    EXPECT_EQ(fin["choice"]["zh-CN"]["Edge"].asString(), "\u4e59\u8bd1");
    EXPECT_FALSE(fin["choice"].isMember("zh_CN"));
    EXPECT_FALSE(fin["choice"].isMember("ZH_CN"));
    RemoveTempFile(ppdPath);
}

HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_ListCapBreakAndBadToken, TestSize.Level1)
{
    std::string toks;
    int n = 0;
    for (char a = 'a'; a <= 'c' && n < 65; a++) {
        for (char b = 'a'; b <= 'z' && n < 65; b++) {
            toks += a;
            toks += b;
            toks += " ";
            n++;
        }
    }
    std::string head = "*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n";
    std::string p1 = CreateTempPpdFile(head + "*cupsLanguages: \"" + toks + "zz\"\n");
    std::string resultJson;
    // 66th token "zz" sits beyond the 64-entry gate budget: break -> reject
    EXPECT_EQ(GetLocalizedStringsFromPpd(p1, "zz", resultJson), E_PRINT_INVALID_PARAMETER);
    RemoveTempFile(p1);
    std::string p2 = CreateTempPpdFile(head + "*cupsLanguages: \"3x en zh_CN\"\n"
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*zh_CN.Finishing None/\u5b8c\u6210: \"\"\n*CloseUI: Finishing\n");
    // invalid list token is skipped, later valid candidate still matches
    Json::Value root = QueryOk(p2, "zh-CN");
    EXPECT_EQ(FindAdvanceOption(root, "Finishing")["choice"]["zh-CN"]["None"].asString(),
        "\u5b8c\u6210");
    RemoveTempFile(p2);
}

HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_CustomChoiceNoCustomDecl, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"zh_CN\"\n") +
        "*OpenUI FeedDirection: PickOne\n*OrderDependency: 22 AnySetup FeedDirection\n"
        "*DefaultFeedDirection: Custom\n*FeedDirection Custom/Custom: \"\"\n"
        "*zh_CN.FeedDirection Custom/\u81ea\u5b9a\u4e49: \"\"\n*CloseUI: FeedDirection\n";
    std::string ppdPath = CreateTempPpdFile(content);
    // host-verified cups compat (ppd.c:1997): a hand-written vendor line
    // "*FeedDirection Custom/..." is stored as choice "_Custom"; the literal
    // "Custom" only appears via "*Custom<Xyz> True:" auto-add. So the entry is
    // a normal choice; the "Custom" spec'd zh line is not reachable by the
    // renamed spec lookup and degrades to the "" placeholder.
    Json::Value root = QueryOk(ppdPath, "zh-CN");
    const Json::Value &fd = FindAdvanceOption(root, "FeedDirection");
    ASSERT_TRUE(fd.isMember("choice"));
    EXPECT_EQ(fd["choice"]["default"]["_Custom"].asString(), "Custom");
    EXPECT_EQ(fd["choice"]["zh-CN"]["_Custom"].asString(), "");
    EXPECT_FALSE(fd.isMember("customParamType"));
    RemoveTempFile(ppdPath);
}

HWTEST_F(PrintCupsPpdLangTest, GetLocalizedStringsFromPpd_EmptyLocalizedTextLine, TestSize.Level1)
{
    std::string content = std::string("*PPD-Adobe: \"4.3\"\n*LanguageEncoding: ISOLatin1\n"
        "*LanguageLevel: \"2\"\n*Manufacturer: \"T\"\n*ModelName: \"T\"\n*NickName: \"T\"\n"
        "*cupsLanguages: \"zh_CN\"\n") +
        "*OpenUI Finishing: PickOne\n*OrderDependency: 20 AnySetup Finishing\n"
        "*DefaultFinishing: None\n*Finishing None/Finish: \"\"\n"
        "*Finishing Edge/EdgeTrim: \"\"\n"
        "*zh_CN.Finishing None/\u5b8c\u6210: \"\"\n"
        "*zh_CN.Finishing Edge/: \"\"\n*CloseUI: Finishing\n";
    std::string ppdPath = CreateTempPpdFile(content);
    // localized line present with empty display text: placeholder "" with key kept,
    // overall response still succeeds via the other hit token
    Json::Value root = QueryOk(ppdPath, "zh-CN");
    const Json::Value &fin = FindAdvanceOption(root, "Finishing");
    const Json::Value &zh = fin["choice"]["zh-CN"];
    EXPECT_EQ(zh["None"].asString(), "\u5b8c\u6210");
    ASSERT_TRUE(zh.isMember("Edge"));
    EXPECT_TRUE(zh["Edge"].isString());
    EXPECT_EQ(zh["Edge"].asString(), "");
    RemoveTempFile(ppdPath);
}

}  // namespace Print
}  // namespace OHOS
