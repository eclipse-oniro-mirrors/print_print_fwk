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
 #include <cstring>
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
    /*
    序列化出口净化：node 原地修复；where 为出口标识（日志归因，如 "advanceOptions"/
    "query-result"），可空。返回 void，修复规模以计数级 W 日志输出。
    */
    static void SanitizeUtf8(Json::Value &node, const char *where = nullptr);

private:
    static size_t Utf8SeqLen(const char *data, size_t len, size_t pos);
    static bool Utf8BufClean(const char *data, size_t len);
    static bool Utf8StrClean(const std::string &str);
    static bool Utf8TreeHasIllegal(const Json::Value &node);
    static std::string Utf8StripIllegal(const char *data, size_t len);
    static Json::Value SanitizeUtf8Node(const Json::Value &node, uint32_t &fixes);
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
返回从 pos 起始、在 [pos, len) 范围内完整且合法的 UTF-8 序列长度（含首字节）；
对非法首字节、被截断的后继字节、缓冲尾悬空前缀、过长编码、代理区(U+D800-DFFF)、
超 U+10FFFF 一律返回 0。指针+长度形参，不产生中间拷贝。
*/
inline size_t PrintJsonUtil::Utf8SeqLen(const char *data, size_t len, size_t pos)
{
    const unsigned char lead = static_cast<unsigned char>(data[pos]);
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
    if (pos + need > len) {
        return 0;
    }
    unsigned int cp = static_cast<unsigned int>(lead) & ((1u << (7u - need)) - 1u);
    for (size_t i = 1; i < need; i++) {
        const unsigned char byte = static_cast<unsigned char>(data[pos + i]);
        if ((byte & 0xC0) != 0x80) {
            return 0;
        }
        cp = (cp << 6) | (static_cast<unsigned int>(byte) & 0x3Fu);
    }
    if ((need == 2 && cp < 0x80u) || (need == 3 && cp < 0x800u) || (need == 4 && cp < 0x10000u)) {
        return 0;   /* 过长编码 */
    }
    if (cp >= 0xD800u && cp <= 0xDFFFu) {
        return 0;   /* UTF-16 代理区 */
    }
    return cp <= 0x10FFFFu ? need : 0;
}

/*
零拷贝判定缓冲区 [data, data+len) 是否为合法 UTF-8。空缓冲视为合法。
*/
inline bool PrintJsonUtil::Utf8BufClean(const char *data, size_t len)
{
    size_t pos = 0;
    while (pos < len) {
        const size_t n = Utf8SeqLen(data, len, pos);
        if (n == 0) {
            return false;
        }
        pos += n;
    }
    return true;
}

inline bool PrintJsonUtil::Utf8StrClean(const std::string &str)
{
    return Utf8BufClean(str.data(), str.size());
}

/*
删除缓冲区中的非法 UTF-8 字节（非法位置逐字节丢弃后继续扫描），保留全部合法序列。
仅在确认存在非法字节后调用（脏路径一次性拷贝）。
*/
inline std::string PrintJsonUtil::Utf8StripIllegal(const char *data, size_t len)
{
    std::string out;
    out.reserve(len);
    size_t pos = 0;
    while (pos < len) {
        const size_t n = Utf8SeqLen(data, len, pos);
        if (n == 0) {
            pos++;
            continue;
        }
        out.append(data, pos, n);
        pos += n;
    }
    return out;
}

/*
递归判断整棵树是否含非法 UTF-8（字符串值经 asCString/size 零拷贝扫描；对象键经
getMemberNames 的短串拷贝）。fast path：全合法时不产生任何 string 构造。
*/
inline bool PrintJsonUtil::Utf8TreeHasIllegal(const Json::Value &node)
{
    if (node.isString()) {
        /*
         * jsoncpp Value::size() for strings returns 0 (not the length); the buffer is
         * NUL-terminated and PPD-derived text never carries embedded NUL (cups line reads
         * stop at NUL), so strlen over asCString is the allocation-free accessor here.
         */
        const char *buf = node.asCString();
        return !Utf8BufClean(buf, strlen(buf));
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
        for (Json::Value::const_iterator it = node.begin(); it != node.end(); ++it) {
            const std::string key = it.name();
            if (!Utf8BufClean(key.c_str(), key.length()) ||
                Utf8TreeHasIllegal(*it)) {
                return true;
            }
        }
    }
    return false;
}

/*
递归净化单个节点：字符串值删非法字节；对象键非法则丢弃整个成员（不重命名，避免与
既有键冲突）；数组递归；数值/布尔/null 原样。fixes 累计修复规模（脏字符串数+丢弃成员数）。
*/
inline Json::Value PrintJsonUtil::SanitizeUtf8Node(const Json::Value &node, uint32_t &fixes)
{
    if (node.isString()) {
        const char *buf = node.asCString();
        return Json::Value(Utf8StripIllegal(buf, strlen(buf)));
    }
    if (node.isArray()) {
        Json::Value arr(Json::arrayValue);
        for (const auto &item : node) {
            arr.append(SanitizeUtf8Node(item, fixes));
        }
        return arr;
    }
    if (node.isObject()) {
        Json::Value obj(Json::objectValue);
        for (Json::Value::const_iterator it = node.begin(); it != node.end(); ++it) {
            const std::string key = it.name();
            if (!Utf8BufClean(key.c_str(), key.length())) {
                fixes++;
                continue;   /* 非法键成员丢弃 */
            }
            obj[key] = SanitizeUtf8Node(*it, fixes);
        }
        return obj;
    }
    return node;
}

/*
公开字符串 UTF-8 合法性判定（供测试与调用方断言）。
*/
inline bool PrintJsonUtil::IsValidUtf8(const std::string &str)
{
    return Utf8StrClean(str);
}

/*
序列化出口的 UTF-8 净化（缺陷 D5）。cups 解析期把 PPD 文本 strlcpy 进定长
char[PPD_MAX_TEXT] 缓冲，多字节字符可能被从中间硬切，得到非法 UTF-8，写出后
客户端严格解析器不可解析。本方法原地净化整棵树：字符串值删非法字节保留合法
前缀；对象键非法则丢弃该成员。全合法时零触碰（fast path 无任何拷贝）。
必须在序列化（WriteString/WriteStringUTF8）之前、对源 Json::Value 本体调用。
where 为出口标识（日志归因），fixes 为修复规模计数（不落文本内容，隐私安全）。
*/
inline void PrintJsonUtil::SanitizeUtf8(Json::Value &node, const char *where)
{
    if (!Utf8TreeHasIllegal(node)) {
        return;
    }
    uint32_t fixes = 0;
    node = SanitizeUtf8Node(node, fixes);
    PRINT_HILOGW("utf8 sanitized at exit %{public}s, fixes=%{public}u",
        (where != nullptr) ? where : "unspecified", fixes);
}
}

#endif // HARMONYOSDEV_PRINT_JSON_HELPER_H