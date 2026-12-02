#include "WinDivertDriver.hpp"

#include <gtest/gtest.h>

namespace gh {

TEST(WinDivertDriverTest, NormalizeDriverBinaryPathStripsPrefixesQuotesAndSlashes) {
  EXPECT_EQ(NormalizeDriverBinaryPath(LR"(\??\C:\Program Files\GreatHole\WinDivert64.sys)"),
            LR"(C:\Program Files\GreatHole\WinDivert64.sys)");
  EXPECT_EQ(NormalizeDriverBinaryPath(LR"(\\?\C:\Program Files\GreatHole\WinDivert64.sys)"),
            LR"(C:\Program Files\GreatHole\WinDivert64.sys)");
  EXPECT_EQ(NormalizeDriverBinaryPath(LR"(  "C:/Program Files/GreatHole/WinDivert64.sys"  )"),
            LR"(C:\Program Files\GreatHole\WinDivert64.sys)");
}

TEST(WinDivertDriverTest, IsSameDriverBinaryPathComparesCaseInsensitively) {
  EXPECT_TRUE(IsSameDriverBinaryPath(LR"(\??\C:\App\WinDivert64.sys)", LR"(c:/app/windivert64.sys)"));
  EXPECT_FALSE(IsSameDriverBinaryPath(LR"(\??\C:\OtherApp\WinDivert64.sys)", LR"(C:\App\WinDivert64.sys)"));
  EXPECT_FALSE(IsSameDriverBinaryPath(L"", LR"(C:\App\WinDivert64.sys)"));
}

TEST(WinDivertDriverTest, StopAndDeleteNonExistentServiceSucceeds) {
  auto result = StopAndDeleteService(L"GreatHoleNonExistentTestService_9f3c7e2a");
  ASSERT_TRUE(result.has_value()) << (result ? "" : result.error().message());
  EXPECT_EQ(*result, WinDivertUnloadStatus::Unloaded);
}

TEST(WinDivertDriverTest, UnloadWithoutLoadedWinDivertDllReturnsUnloaded) {
  auto result = UnloadWinDivertDriver();
  ASSERT_TRUE(result.has_value()) << (result ? "" : result.error().message());
  EXPECT_EQ(*result, WinDivertUnloadStatus::Unloaded);
}

} // namespace gh
