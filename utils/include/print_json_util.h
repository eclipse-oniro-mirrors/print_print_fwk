/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#ifndef PRINT_JSON_UTIL_H
#define PRINT_JSON_UTIL_H

 #include <string>
 #include <memory>
 #include <json/json.h>
 #include <print_log.h>

namespace OHOS::Print {

class PrintJsonUtil {
public:
    static bool IsMember(const Json::Value &jsonObject, const std::string &key);
    static bool Parse(const std::string &root, Json::Value &jsonObject);
    static bool ParseFromStream(Json::IStream &ifs, Json::Value &jsonObject);
    static std::string WriteString(const Json::Value &jsonObject);
    static std::string WriteStringUTF8(const Json::Value &jsonObject);
    static bool FindJsonStringMember(const Json::Value &object, const std::string &member, std::string &result);
    static bool IsValidUtf8(const std::string &str);
    static void SanitizeUtf8(Json::Value &node);

private:
    static size_t Utf8SeqLen(const std::string &str, size_t pos);
    static bool Utf8StrClean(const std::string &str);
    static bool Utf8TreeHasIllegal(const Json::Value &node);
    static std::string Utf8StripIllegal(const std::string &str);
    static Json::Value SanitizeUtf8Node(const Json::Value &node);
};

/*
封装isMember方法，
*/
inline bool PrintJsonUtil::IsMember(const Json::Value &jsonObject, const std::string &key)
{
    if (jsonObject.isObject() || jsonObject.isNull()) {
        return jsonObject.isMember(key);
    } else {
        return false;
    }
}

/*
简单string对象，不包含数组，或者对象格式，使用此方法转换
*/
inline bool PrintJsonUtil::Parse(const std::string &root, Json::Value &jsonObject)
{
    Json::CharReaderBuilder rBuilder;
    std::unique_ptr<Json::CharReader> reader(rBuilder.newCharReader());
    JSONCPP_STRING err;
    if (!reader->parse(root.c_str(), root.c_str() + root.length(), &jsonObject, &err)) {
        PRINT_HILOGE("PrintJsonUtil string parse error!");
        return false;
    }
    return true;
}

/*
复杂string对象，包含[]或{}，使用此方法转换
*/
inline bool PrintJsonUtil::ParseFromStream(Json::IStream &ifs, Json::Value &jsonObject)
{
    Json::CharReaderBuilder rBuilder;
    JSONCPP_STRING err;
    if (!parseFromStream(rBuilder, ifs, &jsonObject, &err)) {
        PRINT_HILOGE("PrintJsonUtil stream parse error!");
        return false;
    }
    return true;
}

inline std::string PrintJsonUtil::WriteString(const Json::Value &jsonObject)
{
    Json::StreamWriterBuilder wBuilder;
    wBuilder["indentation"] = "";
    return Json::writeString(wBuilder, jsonObject);
}

inline std::string PrintJsonUtil::WriteStringUTF8(const Json::Value &jsonObject)
{
    Json::StreamWriterBuilder wBuilder;
    wBuilder["indentation"] = "";
    wBuilder["emitUTF8"] = true;
    return Json::writeString(wBuilder, jsonObject);
}

inline bool PrintJsonUtil::FindJsonStringMember(const Json::Value &object, const std::string &member,
    std::string &result)
{
    if (!PrintJsonUtil::IsMember(object, member) || !object[member].isString()) {
        PRINT_HILOGW("can not find %{public}s", member.c_str());
        return false;
    }
    result = object[member].asString();
    return true;
}

/*
返回从 pos 起始的完整 UTF-8 序列长度（含首字节）；对非法首字节、被截断的后继字节、
串尾悬空前缀、过长编码、代理区(U+D800-DFFF)、超 U+10FFFF 一律返回 0。
*/
inline size_t PrintJsonUtil::Utf8SeqLen(const std::string &str, size_t pos)
{
    const unsigned char lead = static_cast<unsigned char>(str[pos]);
    size_t need = 0;
    if (lead < 0x80) {
        return 1;
    } else if ((lead & 0xE0) == 0xC0) {
        need = 2;
    } else if ((lead & 0xF0) == 0xE0) {
        need = 3;
    } else if ((lead & 0xF8) == 0xF0) {
        need = 4;
    } else {
        return 0;
    }
    if (pos + need > str.size()) {
        return 0;
    }
    unsigned int cp = static_cast<unsigned int>(lead) & ((1u << (7u - need)) - 1u);
    for (size_t i = 1; i < need; i++) {
        const unsigned char byte = static_cast<unsigned char>(str[pos + i]);
        if ((byte & 0xC0) != 0x80) {
            return 0;
        }
        cp = (cp << 6) | (static_cast<unsigned int>(byte) & 0x3Fu);
    }
    if ((need == 2 && cp < 0x80u) || (need == 3 && cp < 0x800u) || (need == 4 && cp < 0x10000u)) {
        return 0;
    }
    if (cp >= 0xD800u && cp <= 0xDFFFu) {
        return 0;
    }
    return cp <= 0x10FFFFu ? need : 0;
}

/*
判断字符串是否为合法 UTF-8（所有序列完整且合法）。空串视为合法。
*/
inline bool PrintJsonUtil::Utf8StrClean(const std::string &str)
{
    size_t pos = 0;
    while (pos < str.size()) {
        const size_t len = Utf8SeqLen(str, pos);
        if (len == 0) {
            return false;
        }
        pos += len;
    }
    return true;
}

/*
删除字符串中的非法 UTF-8 字节，保留全部合法序列。空串/全合法串原样返回。
*/
inline std::string PrintJsonUtil::Utf8StripIllegal(const std::string &str)
{
    std::string out;
    out.reserve(str.size());
    size_t pos = 0;
    while (pos < str.size()) {
        const size_t len = Utf8SeqLen(str, pos);
        if (len == 0) {
            pos++;
            continue;
        }
        out.append(str, pos, len);
        pos += len;
    }
    return out;
}

/*
递归判断整棵树是否含有非法 UTF-8（字符串值或对象键）。
*/
inline bool PrintJsonUtil::Utf8TreeHasIllegal(const Json::Value &node)
{
    if (node.isString()) {
        return !Utf8StrClean(node.asString());
    }
    if (node.isArray()) {
        for (const auto &item : node) {
            if (Utf8TreeHasIllegal(item)) {
                return true;
            }
        }
        return false;
    }
    if (node.isObject()) {
        for (const auto &key : node.getMemberNames()) {
            if (!Utf8StrClean(key) || Utf8TreeHasIllegal(node[key])) {
                return true;
            }
        }
    }
    return false;
}

/*
递归净化单个节点：字符串值删非法字节；对象键非法则丢弃整个成员
（不重命名，避免与既有键冲突）；数组递归；数值/布尔/null 原样。
*/
inline Json::Value PrintJsonUtil::SanitizeUtf8Node(const Json::Value &node)
{
    if (node.isString()) {
        const std::string cleaned = Utf8StripIllegal(node.asString());
        return Json::Value(cleaned);
    }
    if (node.isArray()) {
        Json::Value arr(Json::arrayValue);
        for (const auto &item : node) {
            arr.append(SanitizeUtf8Node(item));
        }
        return arr;
    }
    if (node.isObject()) {
        Json::Value obj(Json::objectValue);
        for (const auto &key : node.getMemberNames()) {
            if (!Utf8StrClean(key)) {
                PRINT_HILOGW("drop member with illegal utf8 key");
                continue;
            }
            obj[key] = SanitizeUtf8Node(node[key]);
        }
        return obj;
    }
    return node;
}

/*
公开字符串 UTF-8 合法性判定（供测试与调用方断言），委托内部 Utf8StrClean。
*/
inline bool PrintJsonUtil::IsValidUtf8(const std::string &str)
{
    return Utf8StrClean(str);
}

/*
序列化出口的 UTF-8 净化（缺陷 D5）。cups 解析期把 PPD 文本 strlcpy 进定长
char[PPD_MAX_TEXT] 缓冲，多字节字符可能被从中间硬切，得到非法 UTF-8，写出后
客户端 JSON 不可解析。本方法原地净化整棵树：字符串值删非法字节保留合法前缀；
对象键非法则丢弃该成员。全程无非法字节时零触碰（不产生拷贝）。
注意：必须在序列化（WriteString/WriteStringUTF8）之前、对源 Json::Value 本体调用。
*/
inline void PrintJsonUtil::SanitizeUtf8(Json::Value &node)
{
    if (!Utf8TreeHasIllegal(node)) {
        return;
    }
    node = SanitizeUtf8Node(node);
    PRINT_HILOGW("utf8 invalid bytes stripped at serialization exit");
}
}

#endif // HARMONYOSDEV_PRINT_JSON_HELPER_H