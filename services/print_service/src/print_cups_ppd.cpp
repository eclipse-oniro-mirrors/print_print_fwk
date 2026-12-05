/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "print_cups_ppd.h"
#include "print_ppd_adapter.h"
#include "print_service_converter.h"
#include "print_log.h"
#include "print_utils.h"
#include "print_cups_client.h"
#include <set>
#include <cmath>
#include <cstdint>
#include <algorithm>
#include <map>
#include <vector>
#include <sstream>
#include <cctype>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#include "utf8_sanitize.h"

namespace OHOS::Print {
using namespace std;

std::string ExtractBundleNameFromPpdName(const std::string &ppdName)
{
    if (ppdName.empty()) {
        return "";
    }

    size_t underscorePos = ppdName.find('_');
    if (underscorePos == std::string::npos) {
        PRINT_HILOGW("Invalid ppdName format (no underscore): %{public}s", ppdName.c_str());
        return "";
    }

    std::string bundleName = ppdName.substr(0, underscorePos);

    return bundleName;
}

std::string ExtractBundleNameFromAbilityName(const std::string &abilityName)
{
    if (abilityName.empty()) {
        return "";
    }

    size_t lastDotPos = abilityName.rfind('.');
    if (lastDotPos == std::string::npos) {
        PRINT_HILOGW("Invalid abilityName format (no dot): %{public}s", abilityName.c_str());
        return "";
    }

    return abilityName.substr(0, lastDotPos);
}

bool ValidateVendorAbilityBundle(const std::string &abilityName, const std::string &ppdName)
{
    if (abilityName.empty()) {
        return false;
    }

    if (ppdName.empty()) {
        PRINT_HILOGI("No ppdName (driver not selected), cannot set vendor ability: %{public}s", abilityName.c_str());
        return false;
    }

    std::string abilityBundle = ExtractBundleNameFromAbilityName(abilityName);
    if (abilityBundle.empty()) {
        PRINT_HILOGW("Failed to extract bundle from abilityName: %{public}s", abilityName.c_str());
        return false;
    }

    std::string ppdBundle = ExtractBundleNameFromPpdName(ppdName);
    if (ppdBundle.empty()) {
        PRINT_HILOGW("Failed to extract bundle from ppdName: %{public}s", ppdName.c_str());
        return false;
    }

    if (abilityBundle != ppdBundle) {
        PRINT_HILOGW("Bundle mismatch: ability=%{public}s, ppd=%{public}s",
            abilityBundle.c_str(), ppdBundle.c_str());
        return false;
    }

    PRINT_HILOGI("Vendor ability bundle validated: ability=%{public}s matches ppd=%{public}s",
        abilityBundle.c_str(), ppdBundle.c_str());
    return true;
}

void ValidateAndClearVendorAbility(PrinterCapability &printerCaps, const std::string &ppdName)
{
    auto prefAbility = printerCaps.GetVendorPrinterPrefAbility();
    if (!prefAbility.empty() && !ValidateVendorAbilityBundle(prefAbility, ppdName)) {
        printerCaps.SetVendorPrinterPrefAbility("");
        PRINT_HILOGI("vendorPrinterPrefAbility validation failed, cleared");
    }

    auto jobAbility = printerCaps.GetVendorJobAttrAbility();
    if (!jobAbility.empty() && !ValidateVendorAbilityBundle(jobAbility, ppdName)) {
        printerCaps.SetVendorJobAttrAbility("");
        PRINT_HILOGI("vendorJobAttrAbility validation failed, cleared");
    }
}

static const char *CUPS_LANGUAGES_KEYWORD = "cupsLanguages";
constexpr size_t SUPPORTED_LANGUAGES_MAX_VALUE_LEN = 4096;
constexpr unsigned int SUPPORTED_LANGUAGES_MAX_COUNT = 64;
constexpr size_t PPD_LANGUAGE_MAX_INPUT_LEN = 32;
constexpr size_t PPD_LANGUAGE_SEG_LEN = 2;
constexpr size_t PPD_LANGUAGE_SCRIPT_LEN = 4;    // script segment (Hans, Hant, Latn...)
constexpr size_t PPD_LANGUAGE_FULL_TAG_LEN = 5;   // ll_CC form, e.g. zh_CN
constexpr size_t PPD_LANGUAGE_SEG_BUF_SIZE = 8;  // segment char buffer (max segment + NUL)

const std::vector<std::string> baseOptionStr = {
    "PageSize",
    "PageRegion",
    "MediaType",
    "ColorModel",
    "OutputMode",
    "cupsPrintQuality",
    "Duplex",
    "JCLDuplex",
    "EFDuplex",
    "EFDuplexing",
    "KD03Duplex",
    "Collate",
    "OutputOrder",
    "CNGrayscale",
    "BRMonoColor",
    "orientation-requested"
};

// Immutable query context: PPD handle + target language, created once per query.
struct PpdLocale {
    ppd_file_t *ppd;
    std::string language;   // caller's tag verbatim: response "language" field + layer keys
    std::string llCC;       // resolved attribute prefix: _ppdLocalizedAttr lookups only
};

static const char *GetLocalizedText(const PpdLocale &ctx, const char *keyword,
    const char *spec, bool &hasTranslation)
{
    ppd_attr_t *locattr = _ppdLocalizedAttr(ctx.ppd, keyword, spec, ctx.llCC.c_str());
    if (locattr == nullptr || locattr->text[0] == '\0') {
        hasTranslation = false;
        return "";
    }
    hasTranslation = true;
    return locattr->text;
}

// Capability zh-layer lookup (D6, 2026-11-27 ruling): a miss (localized attribute absent
// OR inline text empty) yields "" so the app can tell "no inline translation for this
// token" from a real one, and fall back to built-in strings (standard dimensions) or
// the default layer (non-standard). Pre-D6 the absent case returned the caller's
// default text, indistinguishable from a translation; empty-text-as-is legacy nuance
// converges into the same "" placeholder.
const char *GetCNFromPpdAttr(ppd_file_t *ppd, const char *keyword, const char* choice)
{
    ppd_attr_t *locattrCN = _ppdLocalizedAttr(ppd, keyword, choice, "zh_CN");
    if (locattrCN == nullptr || locattrCN->text[0] == '\0') {
        return "";
    }

    return locattrCN->text;
}

ppd_cparam_t *FindCustomParam(ppd_coption_t *coption)
{
    if (coption == nullptr) {
        PRINT_HILOGE("coption is null");
        return nullptr;
    }
    ppd_cparam_t *cparam = nullptr;
    for (cparam = (ppd_cparam_t *)cupsArrayFirst(coption->params);
        cparam != nullptr; cparam = (ppd_cparam_t *)cupsArrayNext(coption->params)) {
        PRINT_HILOGD("name=%{public}s order=%{public}d type=%{public}d minimum=%{public}d maximum=%{public}d",
            cparam->name, cparam->order, cparam->type, cparam->minimum.custom_int, cparam->maximum.custom_int);
        if (cparam->type == PPD_CUSTOM_STRING || cparam->type == PPD_CUSTOM_PASSCODE ||
            cparam->type == PPD_CUSTOM_PASSWORD) {
            break;
        }
    }
    return cparam;
}

Json::Value FindCustomParamLimit(ppd_cparam_t *cparam)
{
    if (cparam == nullptr) {
        PRINT_HILOGE("cparam is null");
        return Json::Value(Json::objectValue);
    }
    Json::Value customParamLimitJs;
    switch (cparam->type) {
        case PPD_CUSTOM_STRING:
            customParamLimitJs["minimum"] = cparam->minimum.custom_string;
            customParamLimitJs["maximum"] = cparam->maximum.custom_string;
            break;
        case PPD_CUSTOM_PASSCODE:
            customParamLimitJs["minimum"] = cparam->minimum.custom_passcode;
            customParamLimitJs["maximum"] = cparam->maximum.custom_passcode;
            break;
        case PPD_CUSTOM_PASSWORD:
            customParamLimitJs["minimum"] = cparam->minimum.custom_password;
            customParamLimitJs["maximum"] = cparam->maximum.custom_password;
            break;
        default:
            PRINT_HILOGW("Unsupported custom param type.");
            break;
    }
    return customParamLimitJs;
}

void GetAdvanceOptJsSingleJSFromOption(ppd_file_t *ppd, ppd_option_t *opt, Json::Value& advanceOptJsSingle,
    bool &hasCustomParam)
{
    Json::Value advanceChoiceJs;
    Json::Value advanceChoiceJsDefaultLanguage;
    Json::Value advanceChoiceJsCNLanguage;
    Json::Value advanceOptionTextJs;

    PRINT_HILOGI("option=%{public}s default=%{public}s text=%{public}s\n", opt->keyword, opt->defchoice, opt->text);
    ppd_choice_t* choices = opt->choices;
    PRINT_CHECK_NULL_RETURN_VOID(choices);
    for (int k = 0; k < opt->num_choices; k++) {
        if (choices + k == nullptr) {
            PRINT_HILOGE("PPD choice found error: %{public}s", opt->keyword);
            break;
        }
        ppd_coption_t *coption = nullptr;
        if (!strcmp(choices[k].choice, "Custom") && (coption = ppdFindCustomOption(ppd, opt->keyword))) {
            ppd_cparam_t *cparam = nullptr;
            if ((cparam = FindCustomParam(coption)) == nullptr) {
                PRINT_HILOGW("Unsupported custom param type.");
                continue;
            }
            advanceOptJsSingle["customParamType"] = cparam->type;
            advanceOptJsSingle["customParamLimit"] = FindCustomParamLimit(cparam);
            hasCustomParam = true;
            if (cparam->type != PPD_CUSTOM_STRING) {
                continue;
            }
        }
        advanceChoiceJsDefaultLanguage[choices[k].choice] = choices[k].text;
        advanceChoiceJsCNLanguage[choices[k].choice] = GetCNFromPpdAttr(ppd, opt->keyword, choices[k].choice);
    }
    advanceChoiceJs["default"] = advanceChoiceJsDefaultLanguage;
    advanceChoiceJs["zh_CN"] = advanceChoiceJsCNLanguage;
    advanceOptionTextJs["default"] = opt->text;
    advanceOptionTextJs["zh_CN"] = GetCNFromPpdAttr(ppd, "Translation", opt->keyword);
    advanceOptJsSingle["choice"] = advanceChoiceJs;
    advanceOptJsSingle["keyword"] = opt->keyword;
    advanceOptJsSingle["optionText"] = advanceOptionTextJs;
    advanceOptJsSingle["uiType"] = opt->ui;
}

void GetAdvanceOptionsFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    cups_array_t *options_arr = ppd->options;
    Json::Value advanceOptJs;
    Json::Value advanceDefaultJs;
    bool hasVendorAbility = !printerCaps.GetVendorPrinterPrefAbility().empty() ||
        !printerCaps.GetVendorJobAttrAbility().empty();
    for (ppd_option_t *opt = (ppd_option_t*)cupsArrayFirst(options_arr);
        opt != nullptr; opt = (ppd_option_t*)cupsArrayNext(options_arr)) {
        if (advanceOptJs.size() > ADVANCE_OPTION_MAXLENGTH) {
            PRINT_HILOGE("AdvanceOption size is over max length!");
            break;
        }
        if (std::find(baseOptionStr.begin(), baseOptionStr.end(), string(opt->keyword)) != baseOptionStr.end()) {
            continue;
        }
        if (opt->ui == PPD_UI_PICKMANY) {
            PRINT_HILOGW("PPD_UI_PICKMANY Found: %{public}s", opt->keyword);
            continue;
        }
        advanceDefaultJs[opt->keyword] = opt->defchoice;
        Json::Value advanceOptJsSingle;
        bool hasCustomParam = false;
        GetAdvanceOptJsSingleJSFromOption(ppd, opt, advanceOptJsSingle, hasCustomParam);
        if (hasVendorAbility && hasCustomParam) {
            PRINT_HILOGW("has vendor ability, skip adding custom params");
            continue;
        }
        advanceOptJs.append(advanceOptJsSingle);
    }
    // D5: PPD-sourced text may carry cups 80-byte truncated UTF-8 tails; sanitize at
    // each serialization exit before writing (values only; shape untouched).
    Utf8Sanitize(advanceOptJs, "advanceOptions");
    printerCaps.SetPrinterAttrNameAndValue("advanceOptions", PrintJsonUtil::WriteString(advanceOptJs).c_str());
    Utf8Sanitize(advanceDefaultJs, "advanceDefault");
    printerCaps.SetPrinterAttrNameAndValue("advanceDefault", PrintJsonUtil::WriteString(advanceDefaultJs).c_str());
}

void ParseVendorAbilityFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    ppd_attr_t *vendorPrefAttr = ppdFindAttr(ppd, "vendorPrinterPrefAbility", nullptr);
    if (vendorPrefAttr != nullptr && vendorPrefAttr->value != nullptr) {
        std::string abilityName = vendorPrefAttr->value;
        printerCaps.SetVendorPrinterPrefAbility(abilityName);
        PRINT_HILOGI("vendorPrinterPrefAbility found: %{public}s", abilityName.c_str());
    }

    ppd_attr_t *vendorJobAttr = ppdFindAttr(ppd, "vendorJobAttrAbility", nullptr);
    if (vendorJobAttr != nullptr && vendorJobAttr->value != nullptr) {
        std::string abilityName = vendorJobAttr->value;
        printerCaps.SetVendorJobAttrAbility(abilityName);
        PRINT_HILOGI("vendorJobAttrAbility found: %{public}s", abilityName.c_str());
    }
}

void FindDefaultPageSize(_ppd_cache_t *ppdCache, ppd_option_t *sizeOption, PrinterCapability &printerCaps)
{
    // find default media size
    if (sizeOption && sizeOption->defchoice) {
        pwg_size_t *pwgSize = _ppdCacheGetSize(ppdCache, sizeOption->defchoice, nullptr);
        if (pwgSize == nullptr) {
            PRINT_HILOGE("Failed to get default page size, pwgSize is nullptr.");
            return;
        }
        PRINT_HILOGI("Default page size: %{public}s, defchoice : %{public}s", pwgSize->map.ppd, sizeOption->defchoice);
        std::string defaultPageSizeId;
        if (!ConvertPageSizeId(pwgSize->map.pwg, defaultPageSizeId)) {
            defaultPageSizeId = std::string(pwgSize->map.ppd);
        }
        printerCaps.SetPrinterAttrNameAndValue("defaultPageSizeId", defaultPageSizeId.c_str());
    } else {
        PRINT_HILOGE("Default page size: None");
    }
}

void ParsePageSizeAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    Json::Value mediaSizeMap;
    Json::Value mediaSizeMapDefaultLanguage;
    Json::Value mediaSizeMapCNLanguage;
    _ppd_cache_t *ppdCache = ppd->cache;
    pwg_size_t *cacheSizes = ppdCache->sizes;
    if (cacheSizes == nullptr) {
        PRINT_HILOGE("cacheSizes get nullptr!");
        return;
    }
    std::vector<PrintPageSize> supportedPageSizes;
    ppd_option_t *sizeOption = ppdFindOption(ppd, "PageSize");

    for (int i = 0; i < ppdCache->num_sizes; i++) {
        pwg_size_t pwgSize = cacheSizes[i];
        ppd_choice_t *sizeChoice = ppdFindChoice(sizeOption, pwgSize.map.ppd);
        if (sizeChoice == nullptr) {
            PRINT_HILOGE("sizeChoice get nullptr!");
            return;
        }
        std::string id = PrintPageSize::MatchPageSize(pwgSize.map.pwg);
        PrintPageSize dst;
        if (!id.empty()) {
            PrintPageSize::FindPageSizeById(id, dst);
        } else {
            dst = PrintPageSize(sizeChoice->text, pwgSize.map.pwg,
                round(pwgSize.width * HUNDRED_OF_MILLIMETRE_TO_INCH / ONE_HUNDRED),
                round(pwgSize.length * HUNDRED_OF_MILLIMETRE_TO_INCH / ONE_HUNDRED));
        }
        supportedPageSizes.emplace_back(dst);

        mediaSizeMapDefaultLanguage[pwgSize.map.pwg] = sizeChoice->text;
        mediaSizeMapCNLanguage[pwgSize.map.pwg] = GetCNFromPpdAttr(ppd, "PageSize",
            sizeChoice->choice);
    }
    mediaSizeMap["default"] = mediaSizeMapDefaultLanguage;
    mediaSizeMap["zh_CN"] = mediaSizeMapCNLanguage;
    printerCaps.SetSupportedPageSize(supportedPageSizes);
    Utf8Sanitize(mediaSizeMap, "mediaSizeMap");   // D5 exit sanitize
    printerCaps.SetPrinterAttrNameAndValue("mediaSizeMap", PrintJsonUtil::WriteString(mediaSizeMap).c_str());
    FindDefaultPageSize(ppdCache, sizeOption, printerCaps);
}

void ParseDuplexModeAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    _ppd_cache_t *ppdCache = ppd->cache;
    std::vector<DuplexModeCode> supportedDuplexModeList = { DUPLEX_MODE_ONE_SIDED };
    if (ppdCache->sides_2sided_long) {
        supportedDuplexModeList.emplace_back(DUPLEX_MODE_TWO_SIDED_LONG_EDGE);
    }
    if (ppdCache->sides_2sided_short) {
        supportedDuplexModeList.emplace_back(DUPLEX_MODE_TWO_SIDED_SHORT_EDGE);
    }
    printerCaps.SetSupportedDuplexMode(std::vector<uint32_t>(supportedDuplexModeList.begin(),
        supportedDuplexModeList.end()));
    if (static_cast<int>(supportedDuplexModeList.size()) <= 1) {
        printerCaps.SetDuplexMode((uint32_t)DUPLEX_MODE_ONE_SIDED);
    } else {
        printerCaps.SetDuplexMode((uint32_t)DUPLEX_MODE_TWO_SIDED_LONG_EDGE);
    }
    std::string duplexModeJson = ConvertListToJson<DuplexModeCode>(supportedDuplexModeList, ConvertDuplexModeToJson);
    printerCaps.SetPrinterAttrNameAndValue("sides-supported", duplexModeJson.c_str());
    // find default duplex mode
    ppd_option_t *duplex = nullptr;
    DuplexModeCode code = DUPLEX_MODE_ONE_SIDED;
    const std::vector<std::string> duplexOptions = { "Duplex", "EFDuplex", "EFDuplexing", "KD03Duplex", "JCLDuplex" };
    for (const auto& option : duplexOptions) {
        duplex = ppdFindOption(ppd, option.c_str());
        if (duplex != nullptr) {
            break;
        }
    }
    // save duplex default option
    if (duplex && duplex->num_choices > 1 && duplex->defchoice != nullptr) {
        if (!strcmp(duplex->defchoice, "DuplexTumble"))
            code = DUPLEX_MODE_TWO_SIDED_SHORT_EDGE;
        else if (!strcmp(duplex->defchoice, "DuplexNoTumble"))
            code = DUPLEX_MODE_TWO_SIDED_LONG_EDGE;
    }
    uint32_t value = static_cast<uint32_t>(code);
    printerCaps.SetPrinterAttrNameAndValue("sides-default", std::to_string(value).c_str());
}

bool FillMediaTypeEntries(ppd_file_t *ppd, ppd_option_t *typeOption, _ppd_cache_t *ppdCache,
    Json::Value &jsonArrayDefaultLanguage, Json::Value &jsonArrayCNLanguage,
    Json::Value &jsonArrayOld, std::vector<std::string> &supportedMediaTypeList)
{
    if (ppdCache->types == nullptr) {
        PRINT_HILOGE("ppdCache types is nullptr!");
        return false;
    }
    for (int i = 0; i < ppdCache->num_types; i++) {
        if (ppdCache->types[i].ppd == nullptr) {
            PRINT_HILOGE("ppdCache types[%{public}d] ppd is nullptr!", i);
            return false;
        }
        ppd_choice_t *typeChoice = ppdFindChoice(typeOption, ppdCache->types[i].ppd);
        if (typeChoice == nullptr) {
            PRINT_HILOGE("typeChoice is nullptr!");
            return false;
        }
        jsonArrayDefaultLanguage[ppdCache->types[i].pwg] = typeChoice->text;
        jsonArrayCNLanguage[ppdCache->types[i].pwg] = GetCNFromPpdAttr(ppd, "MediaType",
            typeChoice->choice);
        // compatible with Spooler USB
        jsonArrayOld.append(ppdCache->types[i].pwg);
        supportedMediaTypeList.emplace_back(std::string(ppdCache->types[i].pwg));
    }
    return true;
}

void ApplyMediaTypeAttributes(PrinterCapability &printerCaps,
    const std::vector<std::string> &supportedMediaTypeList, const Json::Value &jsonArray,
    const Json::Value &jsonArrayOld)
{
    if (supportedMediaTypeList.empty()) {
        return;
    }
    // D5 exit sanitize (local copies: params are const refs; jsonArrayOld is pwg-only
    // but passes through the same guard for uniformity)
    Json::Value sanitizedArray = jsonArray;
    Utf8Sanitize(sanitizedArray, "mediaTypeMap");
    printerCaps.SetPrinterAttrNameAndValue("mediaTypeMap", PrintJsonUtil::WriteString(sanitizedArray).c_str());
    // compatible with Spooler USB
    printerCaps.SetPrinterAttrNameAndValue("media-type-supported",
        PrintJsonUtil::WriteString(jsonArrayOld).c_str());
}

void SetMediaTypeDefault(PrinterCapability &printerCaps, _ppd_cache_t *ppdCache, ppd_option_t *typeOption)
{
    if (typeOption->defchoice == nullptr) {
        PRINT_HILOGE("typeOption->defchoice fail!");
        return;
    }
    const char *typeDefault = _ppdCacheGetType(ppdCache, typeOption->defchoice);
    if (typeDefault == nullptr) {
        PRINT_HILOGE("_ppdCacheGetType typeDefault fail! typeOption: %{public}s", typeOption->defchoice);
        return;
    }
    printerCaps.SetPrinterAttrNameAndValue("media-type-default", typeDefault);
}

void ParseMediaTypeAttributeFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    ppd_option_t *typeOption = ppdFindOption(ppd, "MediaType");
    if (typeOption == nullptr) {
        PRINT_HILOGE("ppdFindOption MediaType fail!");
        return;
    }
    _ppd_cache_t *ppdCache = ppd->cache;
    Json::Value jsonArray;
    Json::Value jsonArrayDefaultLanguage;
    Json::Value jsonArrayCNLanguage;
    // compatible with Spooler USB
    Json::Value jsonArrayOld;
    std::vector<std::string> supportedMediaTypeList;
    if (!FillMediaTypeEntries(ppd, typeOption, ppdCache, jsonArrayDefaultLanguage,
        jsonArrayCNLanguage, jsonArrayOld, supportedMediaTypeList)) {
        return;
    }
    jsonArray["default"] = jsonArrayDefaultLanguage;
    jsonArray["zh_CN"] = jsonArrayCNLanguage;
    printerCaps.SetSupportedMediaType(supportedMediaTypeList);
    ApplyMediaTypeAttributes(printerCaps, supportedMediaTypeList, jsonArray, jsonArrayOld);
    SetMediaTypeDefault(printerCaps, ppdCache, typeOption);
}

void ParseColorModeAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    std::vector<ColorModeCode> supportedColorModes = { ColorModeCode::COLOR_MODE_MONOCHROME };
    ColorModeCode defaultColor = ColorModeCode::COLOR_MODE_MONOCHROME;
    printerCaps.SetColorMode(ColorModeCode::COLOR_MODE_MONOCHROME);
    if (ppd->color_device) {
        printerCaps.SetColorMode(ColorModeCode::COLOR_MODE_COLOR);
        supportedColorModes.emplace_back(ColorModeCode::COLOR_MODE_COLOR);
        defaultColor = ColorModeCode::COLOR_MODE_COLOR;
    }
    printerCaps.SetSupportedColorMode(std::vector<uint32_t>(supportedColorModes.begin(), supportedColorModes.end()));

    std::string keyword = "print-color-mode-supported";
    std::string colorModeJson = ConvertListToJson<ColorModeCode>(supportedColorModes, ConvertColorModeToJson);
    printerCaps.SetPrinterAttrNameAndValue(keyword.c_str(), colorModeJson.c_str());

    uint32_t mode = static_cast<uint32_t>(defaultColor);
    printerCaps.SetPrinterAttrNameAndValue("defaultColorMode", std::to_string(mode).c_str());
}

void ParseQualityAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    std::vector<PrintQualityCode> supportedQualitiesList;
    ppd_option_t *outputMode = ppdFindOption(ppd, "OutputMode");
    if (!outputMode) {
        outputMode = ppdFindOption(ppd, "cupsPrintQuality");
    }
    if (outputMode) {
        if (ppdFindChoice(outputMode, "draft") || ppdFindChoice(outputMode, "fast")) {
            supportedQualitiesList.emplace_back(PrintQualityCode::PRINT_QUALITY_DRAFT);
        }
        supportedQualitiesList.emplace_back(PrintQualityCode::PRINT_QUALITY_NORMAL);
        if (ppdFindChoice(outputMode, "best") || ppdFindChoice(outputMode, "high")) {
            supportedQualitiesList.emplace_back(PrintQualityCode::PRINT_QUALITY_HIGH);
        }
    } else {
        supportedQualitiesList = { PrintQualityCode::PRINT_QUALITY_NORMAL };
    };

    printerCaps.SetSupportedQuality(std::vector<uint32_t>(supportedQualitiesList.begin(),
        supportedQualitiesList.end()));

    // compatible with Spooler USB
    Json::Value supportedQualities;
    for (auto &quality : supportedQualitiesList) {
        Json::Value jsonObject;
        uint32_t value = static_cast<uint32_t>(quality);
        jsonObject["quality"] = value;
        supportedQualities.append(jsonObject);
    }
    std::string attrString = PrintJsonUtil::WriteString(supportedQualities);
    std::string keyword = "print-quality-supported";
    printerCaps.SetPrinterAttrNameAndValue(keyword.c_str(), attrString.c_str());
}

void ParseCustomPageSizeFromPpd(ppd_file_t *ppd, Json::Value &options)
{
    if (ppd == nullptr || ppd->cache == nullptr) {
        PRINT_HILOGE("ppd or cache is nullptr");
        return;
    }
    ppdMarkDefaults(ppd);
    ppd_size_t minSize;
    ppd_size_t maxSize;

    if (ppdPageSizeLimits(ppd, &minSize, &maxSize)) {
        constexpr double POINT_PER_INCH = 72.0;
        double minW = round(minSize.width * ONE_THOUSAND_INCH / POINT_PER_INCH);
        double maxW = round(maxSize.width * ONE_THOUSAND_INCH / POINT_PER_INCH);
        double minH = round(minSize.length * ONE_THOUSAND_INCH / POINT_PER_INCH);
        double maxH = round(maxSize.length * ONE_THOUSAND_INCH / POINT_PER_INCH);
        if (!isfinite(minW) || minW < 0 || minW > UINT32_MAX ||
            !isfinite(maxW) || maxW < 0 || maxW > UINT32_MAX ||
            !isfinite(minH) || minH < 0 || minH > UINT32_MAX ||
            !isfinite(maxH) || maxH < 0 || maxH > UINT32_MAX) {
            PRINT_HILOGE("invalid ppd page size limits, skip customPageSizeRange");
            options["customPageSizeRange"] = Json::Value();
            return;
        }
        uint32_t minWidth = static_cast<uint32_t>(minW);
        uint32_t maxWidth = static_cast<uint32_t>(maxW);
        uint32_t minHeight = static_cast<uint32_t>(minH);
        uint32_t maxHeight = static_cast<uint32_t>(maxH);
        Json::Value rangeJson;
        rangeJson["minWidth"] = minWidth;
        rangeJson["maxWidth"] = maxWidth;
        rangeJson["minHeight"] = minHeight;
        rangeJson["maxHeight"] = maxHeight;
        options["customPageSizeRange"] = rangeJson;
        PRINT_HILOGI("customPageSizeRange: minWidth=%{public}u, maxWidth=%{public}u, "
            "minHeight=%{public}u, maxHeight=%{public}u",
            minWidth, maxWidth, minHeight, maxHeight);
    } else {
        options["customPageSizeRange"] = Json::Value();
        PRINT_HILOGI("customPageSizeRange: not supported (probed)");
    }
}
/* D6: make default/zh_CN key sets of a ppdOptionTextMap entry bidirectionally
   equal-length; missing tokens on either side get the "" placeholder. */
static void MergeTextMapSymmetric(Json::Value &entry)
{
    Json::Value zhLayer = entry.isMember("zh_CN") ?
        entry["zh_CN"] : Json::Value(Json::objectValue);
    Json::Value defLayer = entry["default"];
    for (const auto &token : defLayer.getMemberNames()) {
        if (!zhLayer.isMember(token)) {
            zhLayer[token] = Json::Value("");
        }
    }
    for (const auto &token : zhLayer.getMemberNames()) {
        if (!defLayer.isMember(token)) {
            defLayer[token] = Json::Value("");
        }
    }
    entry["default"] = defLayer;
    entry["zh_CN"] = zhLayer;
}


void SetOptionAttributeFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    Json::Value options;
    if (ppd->nickname) {
        options["make"] = ppd->nickname;
    } else if (ppd->modelname) {
        options["make"] = ppd->modelname;
    } else if (ppd->shortnickname) {
        options["make"] = ppd->shortnickname;
    } else {
        options["make"] = "Bad PPD File";
    }

    if (ppd->manufacturer) {
        options["manufacturer"] = ppd->manufacturer;
    } else {
        options["manufacturer"] = "others";
    }

    Json::Value ppdOptionMap;
    Json::Value ppdOptionTextMap;
    PpdAdapter::BuildOptionMaps(ppd, ppdOptionMap, ppdOptionTextMap);
    // D6: pre-populated textMap zh layer becomes always-written with "" placeholder for
    // miss tokens (adapter emits hit tokens only), mirroring the query-channel textMap shape.
    for (const auto &keyword : ppdOptionTextMap.getMemberNames()) {
        Json::Value &entry = ppdOptionTextMap[keyword];
        if (!entry.isMember("default")) {
            continue;
        }
        MergeTextMapSymmetric(entry);
    }
    if (!ppdOptionMap.empty()) {
        options["ppdDriverType"] = "ppd";
        /* review: setOption catch-all below rewalks both subtrees; no per-map scan */
        options["ppdOptionMap"] = PrintJsonUtil::WriteString(ppdOptionMap);
        options["ppdOptionTextMap"] = PrintJsonUtil::WriteString(ppdOptionTextMap);
    }

    options["ppdAvailableLanguages"] = BuildPpdAvailableLanguages(ppd);
    options["cupsOptions"] = printerCaps.GetPrinterAttrGroupJson();
    ParseCustomPageSizeFromPpd(ppd, options);
    Utf8Sanitize(options, "setOption");   // D5: catch-all (make/manufacturer/nickname etc.)
    std::string optionStr = PrintJsonUtil::WriteString(options);
    PRINT_HILOGD("SetOption: %{public}s", optionStr.c_str());
    printerCaps.SetOption(optionStr);
}

void ParsePrinterAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    ParseColorModeAttributesFromPPD(ppd, printerCaps);
    ParseDuplexModeAttributesFromPPD(ppd, printerCaps);
    ParsePageSizeAttributesFromPPD(ppd, printerCaps);
    ParseQualityAttributesFromPPD(ppd, printerCaps);
    ParseMediaTypeAttributeFromPPD(ppd, printerCaps);
    SetOptionAttributeFromPPD(ppd, printerCaps);
}

// Normalizes the 2-char segment to lowercase IN PLACE; true if valid ll shape.
static bool NormalizeSegToLower(char *seg)
{
    seg[0] = static_cast<char>(tolower(static_cast<unsigned char>(seg[0])));
    seg[1] = static_cast<char>(tolower(static_cast<unsigned char>(seg[1])));
    return seg[0] >= 'a' && seg[0] <= 'z' && seg[1] >= 'a' && seg[1] <= 'z';
}

// Normalizes the 2-char segment to uppercase IN PLACE; true if valid region shape.
static bool NormalizeSegToUpper(char *seg)
{
    seg[0] = static_cast<char>(toupper(static_cast<unsigned char>(seg[0])));
    seg[1] = static_cast<char>(toupper(static_cast<unsigned char>(seg[1])));
    return seg[0] >= 'A' && seg[0] <= 'Z' && seg[1] >= 'A' && seg[1] <= 'Z';
}

// Processes a separator-delimited segment; returns false on invalid grammar.
// Updates ll/region in place; script segments are silently skipped.
static bool ProcessSegment(char *seg, size_t segIdx, std::string &ll, std::string &region)
{
    seg[segIdx] = '\0';  // terminate before read: stale tail bytes from longer segments must not leak
    if (segIdx == PPD_LANGUAGE_SEG_LEN && ll.empty()) {
        if (!NormalizeSegToLower(seg)) {
            return false;
        }
        ll = seg;
    } else if (segIdx == PPD_LANGUAGE_SCRIPT_LEN && !ll.empty()) {
        // Skip script segment (Hans, Hant, Latn, Cyrl...)
    } else if (segIdx == PPD_LANGUAGE_SEG_LEN && !ll.empty() && region.empty()) {
        if (!NormalizeSegToUpper(seg)) {
            return false;
        }
        region = seg;
    } else if (segIdx > 0) {
        return false;
    }
    return true;
}

bool NormalizePpdLanguage(const std::string &input, std::string &language)
{
    PRINT_HILOGD("NormalizePpdLanguage in: %{private}s", input.c_str());
    language.clear();
    if (input.empty() || input.size() > PPD_LANGUAGE_MAX_INPUT_LEN) {
        return false;
    }
    std::string ll;
    std::string region;
    char seg[PPD_LANGUAGE_SEG_BUF_SIZE] = {0};
    size_t segIdx = 0;
    for (size_t i = 0; i <= input.size(); i++) {
        char c = (i < input.size()) ? input[i] : '\0';
        if (c == '-' || c == '_' || c == '\0') {
            if (!ProcessSegment(seg, segIdx, ll, region)) {
                return false;
            }
            segIdx = 0;
            seg[0] = '\0';
            seg[1] = '\0';
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            if (segIdx < PPD_LANGUAGE_SEG_BUF_SIZE - 1) {
                seg[segIdx++] = c;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
    if (ll.empty()) {
        return false;
    }
    language = region.empty() ? ll : (ll + "_" + region);
    PRINT_HILOGD("NormalizePpdLanguage out ok: %{public}s", language.c_str());
    return true;
}
/* Build candidate prefixes for localized-attribute lookup: the normalized
   language itself, then its base language (ll) when a region part exists,
   matching CUPS generic declaration lines (Keyword.ll). */
static void BuildLangCandidates(const std::string &norm, std::vector<std::string> &cands)
{
    cands.push_back(norm);
    if (norm.size() > PPD_LANGUAGE_SEG_LEN && norm[PPD_LANGUAGE_SEG_LEN] == '_') {
        cands.push_back(norm.substr(0, PPD_LANGUAGE_SEG_LEN));
    }
}

/* Map normalized language -> actual localized attribute prefix in attrs
   (names stored as "ll[_CC].Keyword"). cups name lookups are currently
   case-insensitive (ppd_compare_attrs uses _cups_strcasecmp); resolving the
   verbatim prefix keeps the adapter layer keys self-consistent and the
   _ppdLocalizedAttr ll-truncation deterministic (forward defense in case
   lookup semantics become case-sensitive). */
static void BuildAttrPrefixMap(ppd_file_t *ppd, std::map<std::string, std::string> &byNorm)
{
    for (int i = 0; i < ppd->num_attrs; i++) {
        ppd_attr_t *attr = ppd->attrs[i];
        const char *dot = strchr(attr->name, '.');
        if (dot == nullptr) {
            continue;
        }
        size_t plen = static_cast<size_t>(dot - attr->name);
        if (plen != PPD_LANGUAGE_SEG_LEN && plen != PPD_LANGUAGE_FULL_TAG_LEN) {
            continue;
        }
        std::string prefix(attr->name, plen);
        std::string norm;
        if (NormalizePpdLanguage(prefix, norm) && !byNorm.count(norm)) {
            byNorm[norm] = prefix;
        }
    }
}

/* First candidate with an actual attribute prefix wins; fallback keeps the
   normalized form. When no attribute line matches any candidate, each channel
   applies its own miss-placeholder rule. */
static std::string ResolveLangPrefix(const std::vector<std::string> &cands,
    const std::map<std::string, std::string> &byNorm, const std::string &norm)
{
    for (const auto &c : cands) {
        auto it = byNorm.find(c);
        if (it != byNorm.end()) {
            return it->second;
        }
    }
    return norm;
}

static bool LanguageInCupsList(ppd_file_t *ppd, const std::vector<std::string> &cands)
{
    ppd_attr_t *attr = ppdFindAttr(ppd, CUPS_LANGUAGES_KEYWORD, nullptr);
    if (attr == nullptr || attr->value == nullptr || strlen(attr->value) > SUPPORTED_LANGUAGES_MAX_VALUE_LEN) {
        return false;
    }
    std::istringstream stream(attr->value);
    std::string token;
    unsigned int consumed = 0;
    while (stream >> token) {
        if (++consumed > SUPPORTED_LANGUAGES_MAX_COUNT) {
            PRINT_HILOGW("cupsLanguages exceeds %{public}u tokens, remaining ignored in list check",
                SUPPORTED_LANGUAGES_MAX_COUNT);
            break;
        }
        std::string norm;
        if (NormalizePpdLanguage(token, norm) &&
            std::find(cands.begin(), cands.end(), norm) != cands.end()) {
            return true;
        }
    }
    return false;
}

// Parses cupsLanguages attribute value into a deduplicated, normalized array.
// Enforces SUPPORTED_LANGUAGES_MAX_VALUE_LEN and MAX_COUNT bounds.
static void ParseLanguagesFromAttr(const char *value, Json::Value &langArr)
{
    if (strlen(value) > SUPPORTED_LANGUAGES_MAX_VALUE_LEN) {
        return;
    }
    std::istringstream stream(value);
    std::string token;
    std::vector<std::string> added;
    while (stream >> token && added.size() < SUPPORTED_LANGUAGES_MAX_COUNT) {
        std::string norm;
        if (!NormalizePpdLanguage(token, norm)) {
            PRINT_HILOGW("cupsLanguages token invalid, skipped: %{public}s", token.c_str());
            continue;
        }
        if (std::find(added.begin(), added.end(), norm) == added.end()) {
            added.push_back(norm);
            langArr.append(norm);
        }
    }
    if (added.size() >= SUPPORTED_LANGUAGES_MAX_COUNT && (stream >> token)) {
        PRINT_HILOGW("cupsLanguages exceeds %{public}u entries, list truncated", SUPPORTED_LANGUAGES_MAX_COUNT);
    }
}

Json::Value BuildPpdAvailableLanguages(ppd_file_t *ppd)
{
    Json::Value langArr(Json::arrayValue);
    ppd_attr_t *attr = ppdFindAttr(ppd, CUPS_LANGUAGES_KEYWORD, nullptr);
    if (attr != nullptr && attr->value != nullptr) {
        ParseLanguagesFromAttr(attr->value, langArr);
    }
    return langArr;
}

// Pre-populated capability records vendor ability from these PPD attributes
// (ParseVendorAbilityFromPPD); query reads the same file with the same raw test
// (D4-a: divergence only possible for malformed PPD cleared by ValidateAndClear).
static bool HasVendorAbilityAttr(ppd_file_t *ppd)
{
    ppd_attr_t *pref = ppdFindAttr(ppd, "vendorPrinterPrefAbility", nullptr);
    ppd_attr_t *job = ppdFindAttr(ppd, "vendorJobAttrAbility", nullptr);
    return (pref != nullptr && pref->value != nullptr && pref->value[0] != '\0') ||
        (job != nullptr && job->value != nullptr && job->value[0] != '\0');
}

// One advanceOptions entry mirroring GetAdvanceOptJsSingleJSFromOption (pre-populated):
// custom param handling identical; language layer always written, per-token miss
// carries the "" placeholder (D6). anyHit reports real inline translations for resolve.
static void GetLocalizedAdvanceOptJsSingle(const PpdLocale &ctx, ppd_option_t *opt,
    Json::Value &entry, bool &hasCustomParam, bool &anyHit)
{
    Json::Value defaultChoices;
    Json::Value langChoices;
    ppd_choice_t *choices = opt->choices;
    for (int k = 0; k < opt->num_choices; k++) {
        if (choices + k == nullptr) {
            PRINT_HILOGE("PPD choice found error: %{public}s", opt->keyword);
            break;
        }
        ppd_coption_t *coption = nullptr;
        if (!strcmp(choices[k].choice, "Custom") &&
            (coption = ppdFindCustomOption(ctx.ppd, opt->keyword))) {
            ppd_cparam_t *cparam = FindCustomParam(coption);
            if (cparam == nullptr) {
                PRINT_HILOGW("Unsupported custom param type.");
                continue;
            }
            entry["customParamType"] = cparam->type;
            entry["customParamLimit"] = FindCustomParamLimit(cparam);
            hasCustomParam = true;
            if (cparam->type != PPD_CUSTOM_STRING) {
                continue;
            }
        }
        defaultChoices[choices[k].choice] = choices[k].text;
        bool found = false;
        const char *locText = GetLocalizedText(ctx, opt->keyword,
            choices[k].choice, found);
        // D6: miss token -> "" (not the default text) so the app can distinguish
        // an inline translation from a fallback; default layer already carries the text.
        langChoices[choices[k].choice] = Json::Value(locText);
        if (found) {
            anyHit = true;
        }
    }
    entry["choice"]["default"] = defaultChoices;
    entry["choice"][ctx.language] = langChoices;
    entry["optionText"]["default"] = opt->text;
    bool foundText = false;
    const char *locOptText = GetLocalizedText(ctx, "Translation",
        opt->keyword, foundText);
    entry["optionText"][ctx.language] = Json::Value(locOptText);
    if (foundText) {
        anyHit = true;
    }
}

// advanceOptions for the queried language: content set, exclusion rules, entry shape
// and max-count guard mirror GetAdvanceOptionsFromPPD (pre-populated capability)
// exactly - baseOptionStr excluded, PickMany skipped, vendor+custom entry skipped;
// the always-written language layer (miss -> "" placeholder, D6) is the only supplement.
static void BuildLocalizedAdvanceOptions(const PpdLocale &ctx,
    Json::Value &advanceOptJs, bool &hasTranslation)
{
    bool hasVendorAbility = HasVendorAbilityAttr(ctx.ppd);
    for (ppd_option_t *opt = (ppd_option_t*)cupsArrayFirst(ctx.ppd->options);
        opt != nullptr; opt = (ppd_option_t*)cupsArrayNext(ctx.ppd->options)) {
        if (advanceOptJs.size() > ADVANCE_OPTION_MAXLENGTH) {
            PRINT_HILOGE("AdvanceOption size is over max length!");
            break;
        }
        if (std::find(baseOptionStr.begin(), baseOptionStr.end(),
            string(opt->keyword)) != baseOptionStr.end()) {
            continue;
        }
        if (opt->ui == PPD_UI_PICKMANY) {
            PRINT_HILOGW("PPD_UI_PICKMANY Found: %{public}s", opt->keyword);
            continue;
        }
        Json::Value entry;
        bool hasCustomParam = false;
        bool anyHit = false;
        entry["keyword"] = opt->keyword;
        GetLocalizedAdvanceOptJsSingle(ctx, opt, entry, hasCustomParam, anyHit);
        if (hasVendorAbility && hasCustomParam) {
            PRINT_HILOGW("has vendor ability, skip adding custom params");
            continue;
        }
        if (anyHit) {
            hasTranslation = true;
        }
        entry["uiType"] = opt->ui;
        advanceOptJs.append(entry);
    }
}

static void BuildLocalizedMediaSizeMap(const PpdLocale &ctx,
    Json::Value &mediaSizeMap, bool &hasTranslation)
{
    _ppd_cache_t *ppdCache = ctx.ppd->cache;
    if (ppdCache == nullptr || ppdCache->sizes == nullptr) {
        return;
    }
    ppd_option_t *sizeOption = ppdFindOption(ctx.ppd, "PageSize");
    Json::Value built;
    bool anyHit = false;
    for (int i = 0; i < ppdCache->num_sizes; i++) {
        pwg_size_t pwgSize = ppdCache->sizes[i];
        ppd_choice_t *sizeChoice = ppdFindChoice(sizeOption, pwgSize.map.ppd);
        if (sizeChoice == nullptr) {
            PRINT_HILOGE("sizeChoice null: drop whole mediaSizeMap");
            return;
        }
        Json::Value entry;
        entry["default"] = sizeChoice->text;
        bool found = false;
        const char *locSize = GetLocalizedText(ctx, "PageSize", sizeChoice->choice, found);
        entry[ctx.language] = Json::Value(locSize);   // D6: miss 返回 ""，键恒写
        if (found) {
            anyHit = true;
        }
        built[pwgSize.map.pwg] = entry;
    }
    mediaSizeMap = built;
    if (anyHit) {
        hasTranslation = true;
    }
}

// mediaTypeMap for the queried language. Mirrors pre-populated ParseMediaTypeAttributes
// incl. its fail-fast rule (D3): a malformed cache entry drops the WHOLE map (key then
// absent from the response, same shape as capability). Language layer always written
// with per-token "" placeholder on miss (D6, supersedes D1 fallback).
static void BuildLocalizedMediaTypeMap(const PpdLocale &ctx,
    Json::Value &mediaTypeMap, bool &hasTranslation)
{
    _ppd_cache_t *ppdCache = ctx.ppd->cache;
    if (ppdCache == nullptr || ppdCache->types == nullptr) {
        return;
    }
    ppd_option_t *typeOption = ppdFindOption(ctx.ppd, "MediaType");
    Json::Value built;
    bool anyHit = false;
    for (int i = 0; i < ppdCache->num_types; i++) {
        if (ppdCache->types[i].ppd == nullptr) {
            PRINT_HILOGE("types[%{public}d].ppd null: drop whole mediaTypeMap", i);
            return;
        }
        ppd_choice_t *typeChoice = ppdFindChoice(typeOption, ppdCache->types[i].ppd);
        if (typeChoice == nullptr) {
            PRINT_HILOGE("typeChoice null: drop whole mediaTypeMap");
            return;
        }
        Json::Value entry;
        entry["default"] = typeChoice->text;
        bool found = false;
        const char *locType = GetLocalizedText(ctx, "MediaType", typeChoice->choice, found);
        entry[ctx.language] = Json::Value(locType);   // D6: miss 返回 ""，键恒写
        if (found) {
            anyHit = true;
        }
        built[ppdCache->types[i].pwg] = entry;
    }
    mediaTypeMap = built;
    if (anyHit) {
        hasTranslation = true;
    }
}

// Builds ppdOptionTextMap by reusing PpdAdapter's dimension/key pipeline
// (CUPS_PPD_FIELD_MMAP drives selection - zero drift) with the language layer
// keyed by the queried language. The adapter queries real PPD choice names
// internally; language key always present, miss token carries the "" placeholder
// (D6 ruling: no default-text fallback, app-side distinguishes via empty string).
static void BuildLocalizedOptionTextMap(const PpdLocale &ctx,
    Json::Value &textMap, bool &hasTranslation)
{
    Json::Value adapterMap;
    PpdAdapter::BuildOptionTextMap(ctx.ppd, ctx.llCC, adapterMap);
    for (const auto &keyword : adapterMap.getMemberNames()) {
        const Json::Value &entry = adapterMap[keyword];
        if (!entry.isMember("default")) {
            continue;
        }
        Json::Value defLayer = entry["default"];
        Json::Value langChoices = entry.isMember(ctx.llCC) ?
            entry[ctx.llCC] : Json::Value(Json::objectValue);
        if (!langChoices.empty()) {
            hasTranslation = true;
        }
        for (const auto &token : defLayer.getMemberNames()) {
            if (!langChoices.isMember(token)) {
                langChoices[token] = Json::Value("");   // D6: miss 空串占位，不回填 default
            }
        }
        for (const auto &token : langChoices.getMemberNames()) {
            if (!defLayer.isMember(token)) {
                defLayer[token] = Json::Value("");      // 对称补齐：语言独有键入 default 空串
            }
        }
        textMap[keyword]["default"] = defLayer;
        textMap[keyword][ctx.language] = langChoices;
    }
    PRINT_HILOGD("OptionTextMap built: %{public}u dimensions", textMap.size());
}

// Assembled JSON parts from all builders, consumed by BuildLocalizedResultJson.
struct LocalizedResultParts {
    Json::Value advanceOptJs;
    Json::Value mediaSizeMap;
    Json::Value mediaTypeMap;
    Json::Value optionTextMap;
};

static int32_t BuildLocalizedResultJson(const std::string &language,
    const LocalizedResultParts &parts, std::string &resultJson)
{
    Json::Value rootJs;
    rootJs["language"] = language;
    rootJs["advanceOptions"] = parts.advanceOptJs;
    if (!parts.mediaSizeMap.empty()) {
        rootJs["mediaSizeMap"] = parts.mediaSizeMap;  // dropped/empty -> key absent like capability
    }
    if (!parts.mediaTypeMap.empty()) {
        rootJs["mediaTypeMap"] = parts.mediaTypeMap;  // D3: empty (dropped) -> key absent like capability
    }
    rootJs["ppdOptionTextMap"] = parts.optionTextMap;
    // D5: sanitize UTF-8 before serialization (cups may hard-truncate multi-byte
    // PPD text at the 80-byte field boundary, leaving a dangling sequence).
    Utf8Sanitize(rootJs, "query-result");
    resultJson = PrintJsonUtil::WriteStringUTF8(rootJs);
    return E_PRINT_NONE;
}

// Synchronous on-demand query: opens PPD with _PPD_LOCALIZATION_ALL, validates
// language against cupsLanguages list, builds JSON from inline attributes only.
bool QueryPpdAvailableLanguagesFromFile(const std::string &resolvedPpdFilePath, Json::Value &langs)
{
    /* DEFAULT view is sufficient here: only the non-localized cupsLanguages
       attribute is read; localized (ll.) lines are irrelevant to this query. */
    if (resolvedPpdFilePath.empty()) {
        PRINT_HILOGW("ppd file path is empty");
        return false;
    }
    ppd_file_t *ppd = ppdOpenFile(resolvedPpdFilePath.c_str());
    if (ppd == nullptr) {
        PRINT_HILOGE("open ppd file failed: %{private}s", resolvedPpdFilePath.c_str());
        return false;
    }
    langs = BuildPpdAvailableLanguages(ppd);
    ppdClose(ppd);
    return true;
}

int32_t GetLocalizedStringsFromPpd(const std::string &resolvedPpdFilePath,
    const std::string &language, std::string &resultJson)
{
    resultJson.clear();
    // Entry contract: caller tag stays verbatim (echoed as response key); normalization
    // is internal, feeding the candidate chain exact -> base-language fallback,
    // resolved against the actual localized attribute prefixes in this PPD.
    std::string normalizedLanguage;
    if (!NormalizePpdLanguage(language, normalizedLanguage)) {
        PRINT_HILOGE("GetLocalizedStringsFromPpd invalid language format");
        return E_PRINT_INVALID_PARAMETER;
    }
    std::vector<std::string> langCands;
    BuildLangCandidates(normalizedLanguage, langCands);
    ppd_file_t *ppd = _ppdOpenFile(resolvedPpdFilePath.c_str(), _PPD_LOCALIZATION_ALL);
    if (ppd == nullptr) {
        PRINT_HILOGE("Open PPD file failed");
        return E_PRINT_FILE_IO;
    }
    if (!LanguageInCupsList(ppd, langCands)) {
        PRINT_HILOGE("Language not in cupsLanguages list, language: %{private}s", language.c_str());
        ppdClose(ppd);
        return E_PRINT_INVALID_PARAMETER;
    }
    std::map<std::string, std::string> prefixByNorm;
    BuildAttrPrefixMap(ppd, prefixByNorm);
    std::string langPrefix = ResolveLangPrefix(langCands, prefixByNorm, normalizedLanguage);
    ppd->cache = _ppdCacheCreateWithPPD(ppd);
    if (ppd->cache == nullptr) {
        PRINT_HILOGE("PPDCacheCreateWithPPD failed");
        ppdClose(ppd);
        return E_PRINT_FILE_IO;
    }
    PpdLocale ctx = {ppd, language, langPrefix};
    LocalizedResultParts parts;
    bool hasTranslation = false;
    BuildLocalizedAdvanceOptions(ctx, parts.advanceOptJs, hasTranslation);
    BuildLocalizedMediaSizeMap(ctx, parts.mediaSizeMap, hasTranslation);
    BuildLocalizedMediaTypeMap(ctx, parts.mediaTypeMap, hasTranslation);
    BuildLocalizedOptionTextMap(ctx, parts.optionTextMap, hasTranslation);
    ppdClose(ppd);
    if (!hasTranslation) {
        PRINT_HILOGI("No translation found for language: %{private}s", language.c_str());
        return E_PRINT_NONE;
    }
    return BuildLocalizedResultJson(language, parts, resultJson);
}

static int32_t QueryPrinterCapabilityFromPpdPathInternal(const std::string &ppdFilePath, PrinterCapability &printerCaps,
    bool hasVendorBundleContext, const std::string &ppdName)
{
    PRINT_HILOGI("QueryPrinterCapabilityFromPpdPathInternal start %{private}s", ppdFilePath.c_str());
    /* 与按需查询同视图：ALL 装载全部本地化属性行，_ppdLocalizedAttr 以显式
     * ll_CC 查询、不依赖进程 locale；本地化行以 ll. 前缀独立存于 attrs，
     * 不写回 option/choice 文本，default 层无污染。替代 setlocale 侧信道
     * （进程全局态、无 zh locale 设备 setlocale 与 _ppdOpen 双重硬失败）。*/
    ppd_file_t *ppd = _ppdOpenFile(ppdFilePath.c_str(), _PPD_LOCALIZATION_ALL);
    if (ppd == nullptr) {
        PRINT_HILOGE("Open PPD file failed");
        return E_PRINT_FILE_IO;
    }

    ppd->cache = _ppdCacheCreateWithPPD(ppd);
    if (ppd->cache == nullptr) {
        PRINT_HILOGE("PPDCacheCreateWithPPD failed");
        ppdClose(ppd);
        return E_PRINT_FILE_IO;
    }
    ParseVendorAbilityFromPPD(ppd, printerCaps);
    // 仅当调用方携带 bundle 归属上下文（厂商模型目录 PPD，ppdName 含 bundle 名）时才做归属校验。
    // cupsd 落盘 PPD 无归属上下文（ppdName 为空串），ValidateVendorAbilityBundle 对空 ppdName 恒返回 false，
    // 此时若仍执行校验，会把 vendorPrinterPrefAbility/vendorJobAttrAbility 误清空，厂商扩展 UI 静默丢失。
    if (hasVendorBundleContext) {
        ValidateAndClearVendorAbility(printerCaps, ppdName);
    }
    GetAdvanceOptionsFromPPD(ppd, printerCaps);
    ParsePrinterAttributesFromPPD(ppd, printerCaps);

    ppdClose(ppd);
    return E_PRINT_NONE;
}

int32_t QueryPrinterCapabilityFromPPDFile(PrinterCapability &printerCaps, const std::string &ppdName)
{
    std::string ppdFilePath = DelayedSingleton<PrintCupsClient>::GetInstance()->GetCurCupsModelDir() + ppdName;
    std::string resolvedPpdFilePath;
    if (!PrintUtils::ResolveAndValidatePath(ppdFilePath, resolvedPpdFilePath)) {
        return E_PRINT_INVALID_PARAMETER;
    }
    return QueryPrinterCapabilityFromPpdPathInternal(resolvedPpdFilePath, printerCaps, true, ppdName);
}

int32_t QueryPrinterCapabilityFromPpdPath(PrinterCapability &printerCaps, const std::string &ppdFilePath)
{
    std::string resolvedPpdFilePath;
    if (!PrintUtils::ResolveAndValidatePath(ppdFilePath, resolvedPpdFilePath)) {
        // 诊断日志：严格路径校验失败时输出errno与可读性，便于定界（真机曾出现cupsd落盘PPD被误拒）
        PRINT_HILOGE("path check fail, errno = %{public}d, readable = %{public}d, path = %{private}s",
            errno, access(ppdFilePath.c_str(), R_OK), ppdFilePath.c_str());
        return E_PRINT_INVALID_PARAMETER;
    }
    // cupsd 落盘 PPD：无 bundle 归属上下文，跳过归属校验，保留 PPD 中厂商能力原样下发
    return QueryPrinterCapabilityFromPpdPathInternal(resolvedPpdFilePath, printerCaps, false, "");
}

bool FindDuplexChoiceByPwg(ppd_file_t *ppd, const std::string &duplexId, std::string &optName, std::string &choiceName)
{
    if (ppd == nullptr || ppd->cache == nullptr) {
        PRINT_HILOGE("ppd or cache is nullptr");
        return false;
    }
    _ppd_cache_t *ppdCache = ppd->cache;
    if (ppdCache->sides_option == nullptr) {
        PRINT_HILOGE("sides_option is nullptr");
        return false;
    }
    const char *ppdChoice = nullptr;
    if (!strcasecmp(duplexId.c_str(), CUPS_SIDES_ONE_SIDED)) {
        ppdChoice = ppdCache->sides_1sided;
    } else if (!strcasecmp(duplexId.c_str(), CUPS_SIDES_TWO_SIDED_PORTRAIT)) {
        ppdChoice = ppdCache->sides_2sided_long;
    } else if (!strcasecmp(duplexId.c_str(), CUPS_SIDES_TWO_SIDED_LANDSCAPE)) {
        ppdChoice = ppdCache->sides_2sided_short;
    }
    if (ppdChoice != nullptr) {
        optName = ppdCache->sides_option;
        choiceName = ppdChoice;
        return true;
    }
    PRINT_HILOGD("no cache match for duplexId=%{public}s", duplexId.c_str());
    return false;
}

bool FindMediaTypeChoiceByPwg(ppd_file_t *ppd, const std::string &pwgMediaType,
    std::string &ppdChoiceName)
{
    if (ppd == nullptr || ppd->cache == nullptr || ppd->cache->types == nullptr) {
        PRINT_HILOGE("ppd, cache or types is nullptr");
        return false;
    }
    ppd_option_t *typeOption = ppdFindOption(ppd, "MediaType");
    if (typeOption == nullptr) {
        PRINT_HILOGE("ppdFindOption MediaType fail");
        return false;
    }
    _ppd_cache_t *ppdCache = ppd->cache;
    for (int i = 0; i < ppdCache->num_types; i++) {
        if (!strcasecmp(pwgMediaType.c_str(), ppdCache->types[i].pwg)) {
            ppd_choice_t *typeChoice = ppdFindChoice(typeOption, ppdCache->types[i].ppd);
            if (typeChoice != nullptr) {
                ppdChoiceName = typeChoice->choice;
                return true;
            }
        }
    }
    PRINT_HILOGD("no cache match for pwgMediaType=%{public}s", pwgMediaType.c_str());
    return false;
}

bool FindPageSizeChoiceByPwg(ppd_file_t *ppd, const std::string &pageSizeId, std::string &ppdChoiceName)
{
    if (ppd == nullptr || ppd->cache == nullptr || ppd->cache->sizes == nullptr) {
        PRINT_HILOGE("ppd, cache or sizes is nullptr");
        return false;
    }

    ppd_option_t *sizeOption = ppdFindOption(ppd, PPD_OPT_NAME_PAGESIZE.c_str());
    if (sizeOption == nullptr) {
        PRINT_HILOGE("FindPageSizeChoiceByPwg: ppdFindOption PageSize fail");
        return false;
    }

    // Prefer the application/pageSize.name form (map.pwg). Also accept persisted legacy ids:
    // standard enum ids, PPD keywords and PPD choice text, without rewriting the stored data.
    std::string pwgName = pageSizeId;
    PrintPageSize pageSize;
    if (PrintPageSize::FindPageSizeById(pageSizeId, pageSize)) {
        pwgName = pageSize.GetName();
    }
    _ppd_cache_t *ppdCache = ppd->cache;
    pwg_size_t *cacheSizes = ppdCache->sizes;
    for (int i = 0; i < ppdCache->num_sizes; i++) {
        const pwg_size_t &pwgSize = cacheSizes[i];
        ppd_choice_t *sizeChoice = ppdFindChoice(sizeOption, pwgSize.map.ppd);
        if (sizeChoice == nullptr) {
            continue;
        }
        if (pwgName == pwgSize.map.pwg || pageSizeId == pwgSize.map.ppd || pageSizeId == sizeChoice->text) {
            ppdChoiceName = sizeChoice->choice;
            return true;
        }
    }
    PRINT_HILOGD("no cache match for pageSizeId=%{public}s", pageSizeId.c_str());
    return false;
}

bool FindPpdOptionInfo(ppd_file_t *ppd, const std::string &type,
    ppd_option_t *&ppdOption, const CupsOptionInfo *&optInf)
{
    auto optRange = CUPS_PPD_FIELD_MMAP.equal_range(type);
    for (auto it = optRange.first; it != optRange.second; ++it) {
        ppdOption = ppdFindOption(ppd, it->second.name.c_str());
        if (ppdOption != nullptr) {
            optInf = &it->second;
            return true;
        }
    }
    PRINT_HILOGW("FindPpdOptionInfo: no PPD option found for type=%{public}s", type.c_str());
    return false;
}

bool FindChoiceByMap(ppd_option_t *ppdOption, const CupsOptionInfo *optInf,
    const std::string &val, std::string &choiceName)
{
    auto choiceRange = optInf->choiceMmap.equal_range(val);
    for (auto it = choiceRange.first; it != choiceRange.second; ++it) {
        ppd_choice_t *ppdChoice = ppdFindChoice(ppdOption, it->second.c_str());
        if (ppdChoice != nullptr) {
            choiceName = ppdChoice->choice;
            return true;
        }
    }

    return false;
}

bool FindChoiceInPpdOption(ppd_option_t *ppdOption, const std::string &val,
    std::string &choiceName)
{
    if (ppdOption == nullptr) {
        PRINT_HILOGE("FindChoiceInPpdOption: ppdOption is nullptr");
        return false;
    }
    for (int i = 0; i < ppdOption->num_choices; i++) {
        ppd_choice_t *choice = &ppdOption->choices[i];
        if (!strcasecmp(val.c_str(), choice->choice)) {
            choiceName = choice->choice;
            return true;
        }
        if (!strcasecmp(val.c_str(), choice->text)) {
            choiceName = choice->choice;
            return true;
        }
    }
    PRINT_HILOGD("FindChoiceInPpdOption: no match for val=%{public}s", val.c_str());
    return false;
}

bool ConvertOptionAndChoiceNameToPpd(ppd_file_t *ppd, const std::string &type, const std::string &val,
    std::string &optName, std::string &choiceName)
{
    ppd_option_t *ppdOption = nullptr;
    const CupsOptionInfo *optInf = nullptr;
    if (!FindPpdOptionInfo(ppd, type, ppdOption, optInf)) {
        optName = type;
        choiceName = val;
        return false;
    }
    optName = optInf->name;

    if (type == PRINT_PARAM_TYPE_DUPLEX_MODE && FindDuplexChoiceByPwg(ppd, val, optName, choiceName)) {
        return true;
    }
    if (type == PRINT_PARAM_TYPE_PAGE_SIZE && FindPageSizeChoiceByPwg(ppd, val, choiceName)) {
        return true;
    }
    if (type == PRINT_PARAM_TYPE_MEDIA_TYPE && FindMediaTypeChoiceByPwg(ppd, val, choiceName)) {
        return true;
    }
    if (FindChoiceByMap(ppdOption, optInf, val, choiceName)) {
        return true;
    }
    if (FindChoiceInPpdOption(ppdOption, val, choiceName)) {
        return true;
    }

    PRINT_HILOGW("no match for type=%{public}s, val=%{public}s", type.c_str(), val.c_str());
    choiceName = val;
    return false;
}

int32_t MarkPpdOption(ppd_file_t *ppd, const std::string &type, const std::string &val)
{
    std::string optName;
    std::string choiceName;
    ConvertOptionAndChoiceNameToPpd(ppd, type, val, optName, choiceName);
    PRINT_HILOGD("type=%{public}s, optName=%{public}s; val=%{public}s, choiceName=%{public}s",
        type.c_str(), optName.c_str(), val.c_str(), choiceName.c_str());

    return ppdMarkOption(ppd, optName.c_str(), choiceName.c_str());
}

int32_t CheckPpdConflicts(ppd_file_t *ppd, const std::string &type,
    const std::string &val, std::vector<std::string>& conflictTypes)
{
    conflictTypes.clear();
    std::string optName;
    std::string choiceName;
    ConvertOptionAndChoiceNameToPpd(ppd, type, val, optName, choiceName);
    PRINT_HILOGI("CheckPpdConflicts: type=%{public}s, val=%{public}s, optName=%{public}s, choiceName=%{public}s",
        type.c_str(), val.c_str(), optName.c_str(), choiceName.c_str());

    cups_option_t *conflictOptions = nullptr;
    int32_t conflictsNum = cupsGetConflicts(ppd, optName.c_str(), choiceName.c_str(), &conflictOptions);
    PRINT_HILOGI("cupsGetConflicts returned %{public}d conflicts", conflictsNum);
    for (int32_t idx = 0; idx < conflictsNum; ++idx) {
        if (optName == conflictOptions[idx].name) {
            continue;
        }
        PRINT_HILOGI("conflict[%{public}d]: option=%{public}s, choice=%{public}s",
            idx, conflictOptions[idx].name, conflictOptions[idx].value);

        auto it = MAP_CUPS_OPTNAME_TO_TYPE.find(conflictOptions[idx].name);
        if (it != MAP_CUPS_OPTNAME_TO_TYPE.end()) {
            conflictTypes.emplace_back(it->second);
        } else {
            conflictTypes.emplace_back(conflictOptions[idx].name);
        }
    }

    if (conflictOptions != nullptr) {
        cupsFreeOptions(conflictsNum, conflictOptions);
    }

    return conflictsNum;
}

// 本地 PPD 文件大小上限 1MB
constexpr int64_t MAX_PPD_FILE_SIZE = 1 * 1024 * 1024;

bool ValidatePpdFd(int fd)
{
    if (fd < 0) {
        PRINT_HILOGE("Invalid PPD fd: %{public}d", fd);
        return false;
    }
    // ① 用 lseek 取大小，不读内容
    off_t size = lseek(fd, 0, SEEK_END);
    if (size <= 0) {
        PRINT_HILOGE("Invalid PPD file size: %{public}d", static_cast<int>(size));
        return false;
    }
    if (size > MAX_PPD_FILE_SIZE) {
        PRINT_HILOGE("PPD file exceeds 1MB limit, size: %{public}d", static_cast<int>(size));
        return false;
    }
    lseek(fd, 0, SEEK_SET);

    // ② dup 后交给 ppdOpenFd 解析，原 fd 保留给后续读取
    int dupFd = dup(fd);
    if (dupFd < 0) {
        PRINT_HILOGE("Failed to duplicate fd");
        return false;
    }
    // ppdOpenFd 的 fd 归属：打开成功时由 cupsFileClose 关闭 dupFd（含解析失败）；
    // 仅 cupsFileOpenFd 失败（PPD_FILE_OPEN_ERROR）时 dupFd 未关闭，需手动 close
    ppd_file_t *ppd = ppdOpenFd(dupFd);
    if (ppd == nullptr) {
        int line = 0;
        ppd_status_t status = ppdLastError(&line);
        PRINT_HILOGE("PPD validation failed: %{public}s (line %{public}d)",
            ppdErrorString(status), line);
        if (status == PPD_FILE_OPEN_ERROR) {
            close(dupFd);
        }
        return false;
    }
    ppdClose(ppd);
    return true;
}

}