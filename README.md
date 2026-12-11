# 净网 IP / JingWangIP
Android VPN 网络诊断工具，v0.1.0 源码首版。无需 Root，不建立或切换 VPN；不读取账号或浏览历史。

## 功能
- Android 默认网络 VPN 状态、应用实际 IPv4/IPv6 公网出口（ipify）；ASN、归属地、机构（ipapi.is）。
- 可选 ipapi.is 风险情报、AbuseIPDB 90 天滥用情报；两者都有数据才计算本地信誉分（60% 反向滥用分、40% 滥用标记）。未知不当作安全。VPN、机房及代理标记不等于恶意。
- Claude、ChatGPT、Gemini、GitHub、Google 公共 HTTPS 页面响应状态和耗时。不登录、不跟随重定向；不能据此判断服务账号资格或风控。
- 用户主动开启前台服务后每 5 分钟检查，网络变化 2 秒防抖，出口变化、VPN 断开、检测失败通知。情报缓存 30 分钟，手动深度检测刷新。监控可停止，系统可能终止后台服务。
- 本地最近 100 条检测历史、可清空。数据源密钥可选，保存在应用私有 SharedPreferences（未加密），不随备份或提交。应用首次请求前明确征得授权。第三方服务会收到出口 IP。

## 构建
Android SDK 35、JDK 17、Gradle 8.9；Android Studio 打开项目同步，或 `gradle testDebugUnitTest assembleDebug`。APK 路径 `app/build/outputs/apk/debug/app-debug.apk`。GitHub Actions 配置可运行同样的构建并上传 APK artifact。没有 Gradle wrapper；工作流安装固定版本 Gradle。调试 APK 不适合作为长期正式签名升级包。

## 当前边界
无密钥的 ipapi.is 不返回风险标记，AbuseIPDB 需密钥；接口可能限流或调整。评分只描述有限的公开滥用情报，不是任何 AI 平台的内部风险分，不承诺账号安全。分应用代理可能让目标应用与本应用的出口不同。IPv6 可达和系统 DNS 地址不构成泄漏证据；主动 DNS 泄漏检测、丢包/抖动、跨 IP 趋势统计、Room、WorkManager、正式签名、美化尚待实现。当前 UI 为原生轻量界面，非 Material 3 完整视觉。当前环境未提供 Android SDK/Gradle，尚未编译和真机验证。

## 数据源
- https://www.ipify.org/
- https://ipapi.is/developers.html
- https://docs.abuseipdb.com/

## 版本管理
每次修改更新 CHANGELOG.md（问题、原因、修改、测试结果）；未验证的事项不得标记已修复。请建立独立私有仓库，不在其它应用仓库混合提交。
