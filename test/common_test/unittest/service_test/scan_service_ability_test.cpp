/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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
#include "mock_bundle_mgr.h"
#define private public
#include "scan_service_ability.h"
#include "escl_driver_manager.h"
#undef private
#include "scan_discover_data.h"
#include "scan_system_data.h"
#include "scan_constant.h"
#include "sane_option_descriptor.h"
#include "system_ability_definition.h"
#include "scan_service_utils.h"
#include "mock_scan_callback_proxy.h"
#include "scan_task.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Scan {
class ScanServiceAbilityTest : public testing::Test {
public:
    ScanServiceAbilityTest() : deathRecipient(nullptr), obj(nullptr), scanSa(nullptr), testNo(0), scannerId("")
    {}

    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void SetScannerId(const std::string &scannerId);

    sptr<IRemoteObject::DeathRecipient> deathRecipient;
    sptr<Print::MockBundleMgr> obj;
    sptr<ScanServiceAbility> scanSa;
    int32_t testNo;
    std::string scannerId;
    std::set<ScanErrorCode> allStatus;
};

void ScanServiceAbilityTest::SetUpTestCase(void)
{
    SCAN_HILOGD("ScanServiceAbilityTest SetUpTestCase");
}

void ScanServiceAbilityTest::TearDownTestCase(void)
{
    SCAN_HILOGD("ScanServiceAbilityTest TearDownTestCase");
}

void ScanServiceAbilityTest::SetUp(void)
{
    scanSa = ScanServiceAbility::GetInstance();
    EXPECT_TRUE(scanSa != nullptr);
    allStatus.insert({E_SCAN_NONE,
        E_SCAN_NO_PERMISSION,
        E_SCAN_INVALID_PARAMETER,
        E_SCAN_GENERIC_FAILURE,
        E_SCAN_SERVER_FAILURE,
        E_SCAN_UNSUPPORTED,
        E_SCAN_CANCELLED,
        E_SCAN_DEVICE_BUSY,
        E_SCAN_INVAL,
        E_SCAN_EOF,
        E_SCAN_JAMMED,
        E_SCAN_NO_DOCS,
        E_SCAN_COVER_OPEN,
        E_SCAN_IO_ERROR,
        E_SCAN_NO_MEM,
        E_SCAN_ACCESS_DENIED});
    SCAN_HILOGD("ScanServiceAbilityTest : %{public}d", ++testNo);
}

void ScanServiceAbilityTest::SetScannerId(const std::string &scannerId)
{
    EXPECT_TRUE(!scannerId.empty());
    this->scannerId = scannerId;
}

/**
 * @tc.name: ScanServiceAbilityTest_0001
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_001_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->InitScan();
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0002
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_002_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->ExitScan();
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0003
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_004_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->GetScannerList();
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0005
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_005_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->OpenScanner(scannerId);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0006
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_006_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->CloseScanner(scannerId);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0007
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_007_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    ScanOptionDescriptor desc;
    status = scanSa->GetScanOptionDesc(scannerId, 0, desc);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0008
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_008_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    ScanOptionDescriptor desc;
    status = scanSa->GetScanOptionDesc(scannerId, 0, desc);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0009
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_009_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    ScanOptionValue value;
    status = scanSa->OpScanOptionValue(scannerId, 0, SCAN_ACTION_GET_VALUE, value);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0010
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_010_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    ScanParameters para;
    status = scanSa->GetScanParameters(scannerId, para);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0011
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_011_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    bool batchMode = false;
    status = scanSa->StartScan(scannerId, batchMode);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0013
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_013_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->CancelScan(scannerId);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0016
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_016_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->On(scannerId, "scan", nullptr);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0017
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_017_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->Off(scannerId, "scan");
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0019
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_019_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    ScanProgress prog;
    status = scanSa->GetScanProgress(scannerId, prog);
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0020
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_020_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->StartScanOnce(scannerId);
    EXPECT_TRUE(allStatus.count(static_cast<ScanErrorCode>(status)));
}

/**
 * @tc.name: ScanServiceAbilityTest_0021
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_021_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    ScanTask scanTask(scannerId, 100, false);
    scanSa->StartScanTask(scanTask);
    ScanProgress prog;
    status = scanSa->GetScanProgress(scannerId, prog);
    EXPECT_TRUE(allStatus.count(static_cast<ScanErrorCode>(status)));
}

/**
 * @tc.name: ScanServiceAbilityTest_0022
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_022_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->InitScan();
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0023
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_023_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->ExitScan();
    EXPECT_EQ(status, E_SCAN_NONE);
}

/**
 * @tc.name: ScanServiceAbilityTest_0024
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_024_NeedRename, TestSize.Level1)
{
    SetUp();
    scanSa->UnloadSystemAbility();
}

/**
 * @tc.name: ScanServiceAbilityTest_0025
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_025_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->StartScanOnce(scannerId);
    EXPECT_TRUE(allStatus.count(static_cast<ScanErrorCode>(status)));
}

/**
 * @tc.name: ScanServiceAbilityTest_0026
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_026_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    ScanTask scanTask(scannerId, 100, false);
    scanSa->StartScanTask(scanTask);
    ScanProgress prog;
    status = scanSa->GetScanProgress(scannerId, prog);
    EXPECT_TRUE(allStatus.count(static_cast<ScanErrorCode>(status)));
}

/**
 * @tc.name: ScanServiceAbilityTest_0027
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_027_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    ScanTask scanTask(scannerId, 100, false);
    scanSa->StartScanTask(scanTask);
    ScanProgress prog;
    status = scanSa->GetScanProgress(scannerId, prog);
    EXPECT_TRUE(allStatus.count(static_cast<ScanErrorCode>(status)));
}

/**
 * @tc.name: ScanServiceAbilityTest_0028
 * @tc.desc: Verify the sub function.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScanServiceAbilityTest, integer_sub_028_NeedRename, TestSize.Level1)
{
    SetUp();
    int32_t status = E_SCAN_NONE;
    status = scanSa->StartScanOnce(scannerId);
    EXPECT_TRUE(allStatus.count(static_cast<ScanErrorCode>(status)));
}

HWTEST_F(ScanServiceAbilityTest, GetDeviceName_NoDiscovery_FallbackNonEmpty, TestSize.Level1)
{
    SetUp();
    std::string scannerId = "airscan:eSCL:scanner:http://192.168.1.50:80/eSCL/";
    std::string deviceName = scanSa->GetDeviceName(scannerId);
    EXPECT_FALSE(deviceName.empty());

    EXPECT_EQ(scanSa->GetDeviceName("usb:scanner:001"), "usb:scanner:001");
}

HWTEST_F(ScanServiceAbilityTest, GetDeviceName_AddedScanner_ReturnsStoredName, TestSize.Level1)
{
    SetUp();
    const std::string uniqueId = "TCP192.168.1.60";
    ScanDeviceInfo info;
    info.SetDiscoverMode(ScannerDiscoveryMode::TCP_MODE);
    info.SetUniqueId("192.168.1.60");
    info.SetDeviceId("airscan:eSCL:scanner:http://192.168.1.60:80/eSCL/");
    info.SetDeviceName("Office Scanner");
    ScanSystemData::GetInstance().InsertScannerInfo(uniqueId, info);

    EXPECT_EQ(scanSa->GetDeviceName("airscan:eSCL:scanner:http://192.168.1.60:80/eSCL/"),
        "Office Scanner");

    ScanSystemData::GetInstance().DeleteScannerInfo(uniqueId);
}

class EsclDriverManagerTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() override {}
    void TearDown() override {}
};

HWTEST_F(EsclDriverManagerTest, InjectLineartOption_StringList_AddLineart, TestSize.Level1)
{
    SaneOptionDescriptor saneDesc;
    saneDesc.optionConstraintType_ = SANE_CONSTRAINT_STRING_LIST;
    saneDesc.optionName_ = "mode";
    saneDesc.optionConstraintString_ = {"Color", "Gray"};

    EsclDriverManager::InjectLineartOption(saneDesc);

    EXPECT_EQ(saneDesc.optionConstraintString_.size(), 3u);
    EXPECT_EQ(saneDesc.optionConstraintString_[2], SCAN_MODE_LINEART);
}

HWTEST_F(EsclDriverManagerTest, InjectLineartOption_AlreadyHasLineart_NoChange, TestSize.Level1)
{
    SaneOptionDescriptor saneDesc;
    saneDesc.optionConstraintType_ = SANE_CONSTRAINT_STRING_LIST;
    saneDesc.optionName_ = "mode";
    saneDesc.optionConstraintString_ = {"Color", "Gray", "Lineart"};

    EsclDriverManager::InjectLineartOption(saneDesc);

    EXPECT_EQ(saneDesc.optionConstraintString_.size(), 3u);
}

HWTEST_F(EsclDriverManagerTest, InjectLineartOption_NotStringList_NoChange, TestSize.Level1)
{
    SaneOptionDescriptor saneDesc;
    saneDesc.optionConstraintType_ = SANE_CONSTRAINT_RANGE;
    saneDesc.optionName_ = "mode";

    EsclDriverManager::InjectLineartOption(saneDesc);

    EXPECT_TRUE(saneDesc.optionConstraintString_.empty());
}

HWTEST_F(EsclDriverManagerTest, InjectLineartOption_NotModeOption_NoChange, TestSize.Level1)
{
    SaneOptionDescriptor saneDesc;
    saneDesc.optionConstraintType_ = SANE_CONSTRAINT_STRING_LIST;
    saneDesc.optionName_ = "resolution";
    saneDesc.optionConstraintString_ = {"300", "600"};

    EsclDriverManager::InjectLineartOption(saneDesc);

    EXPECT_EQ(saneDesc.optionConstraintString_.size(), 2u);
}

HWTEST_F(EsclDriverManagerTest, ShouldDowngradeBwMode_AirscanLineart_ReturnTrue, TestSize.Level1)
{
    std::string scannerId = "airscan:eSCL:scanner:http://192.168.1.100";
    std::string value = SCAN_MODE_LINEART;

    bool result = EsclDriverManager::ShouldDowngradeBwMode(scannerId, value);

    EXPECT_TRUE(result);
}

HWTEST_F(EsclDriverManagerTest, ShouldDowngradeBwMode_AirscanColor_ReturnFalse, TestSize.Level1)
{
    std::string scannerId = "airscan:eSCL:scanner:http://192.168.1.100";
    std::string value = "Color";

    bool result = EsclDriverManager::ShouldDowngradeBwMode(scannerId, value);

    EXPECT_FALSE(result);
}

HWTEST_F(EsclDriverManagerTest, ShouldDowngradeBwMode_NonAirscanLineart_ReturnFalse, TestSize.Level1)
{
    std::string scannerId = "usb:scanner:001";
    std::string value = SCAN_MODE_LINEART;

    bool result = EsclDriverManager::ShouldDowngradeBwMode(scannerId, value);

    EXPECT_FALSE(result);
}

HWTEST_F(EsclDriverManagerTest, GenerateEsclScannerInfo_CarriesUuidAndIp, TestSize.Level1)
{
    ScanDeviceInfoTCP rawInfo;
    rawInfo.addr = "192.168.1.100";
    rawInfo.port = "80";
    rawInfo.deviceName = "Office Scanner";
    rawInfo.uuid = "uuid-1234";
    ScanDeviceInfo info;

    ASSERT_TRUE(EsclDriverManager::GenerateEsclScannerInfo(rawInfo, info));
    EXPECT_EQ(info.GetUuid(), "uuid-1234");
    EXPECT_EQ(info.GetUniqueId(), "192.168.1.100");
    EXPECT_EQ(info.GetDeviceId(), "airscan:eSCL:scanner:http://192.168.1.100:80/eSCL/");
    EXPECT_EQ(info.GetDiscoverMode(), ScannerDiscoveryMode::TCP_MODE);
}

HWTEST_F(EsclDriverManagerTest, SetEsclDevice_IpChanged_DropsStaleEntry, TestSize.Level1)
{
    auto& discoverData = ScannerDiscoverData::GetInstance();
    discoverData.ClearEsclDevices();
    ScanDeviceInfo oldInfo;
    oldInfo.SetUuid("uuid-1");
    oldInfo.SetDeviceId("airscan:eSCL:scanner:http://192.168.1.10:80/eSCL/");
    oldInfo.SetUniqueId("192.168.1.10");
    discoverData.SetEsclDevice("192.168.1.10", oldInfo);

    ScanDeviceInfo newInfo;
    newInfo.SetUuid("uuid-1");
    newInfo.SetDeviceId("airscan:eSCL:scanner:http://192.168.1.20:80/eSCL/");
    newInfo.SetUniqueId("192.168.1.20");
    discoverData.SetEsclDevice("192.168.1.20", newInfo);

    auto devices = discoverData.GetAllEsclDevices();
    EXPECT_EQ(devices.size(), 1u);
    ScanDeviceInfo found;
    EXPECT_FALSE(discoverData.GetEsclDevice("192.168.1.10", found));
    EXPECT_TRUE(discoverData.GetEsclDevice("192.168.1.20", found));
    EXPECT_EQ(found.GetDeviceId(), "airscan:eSCL:scanner:http://192.168.1.20:80/eSCL/");
    discoverData.ClearEsclDevices();
}

}  // namespace Scan

}  // namespace OHOS
