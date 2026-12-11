# 更新记录
## 0.1.0
- 需求：VPN 网络诊断、出口变动提醒、历史、AI 平台连通性。
- 原因：单个 IP 检测来源不足以判断信誉；Android 分应用代理使出口可能不同，且网站响应不代表账号资格。
- 修改：新增并发 HTTPS 检测、多源情报、未知状态、可选 API 密钥、前台监控与 30 分钟缓存、历史记录、构建工作流。
- 实现取舍：SharedPreferences 而非 Room，前台服务而非 WorkManager，信誉评分独立于网络延迟。ipapi.is 与 AbuseIPDB 替代初案的全部服务集合。
- 测试：已添加信誉算法单元测试，并用 Kotlin 独立运行 7 项评分断言全部通过；当前环境无 SDK/Gradle，编译、API 真实响应及 Android 14 真机均待验证。
- 后续：DNS/IPv6 泄漏专门验证、抖动丢包、密钥加密、评分校准、后台限制测试、正式签名。

## 0.1.0 CI 修复
- 问题：首次 APK 构建失败，尚未编译源码。
- 根因：setup-android@v3 调用 sdkmanager tools，旧 SDK 包已不可用（run 48713886012）。
- 方案：使用 Ubuntu runner 预装 Android SDK，直接检查并安装 platform 35、build-tools 35.0.0；保留单元测试及 APK artifact。
- 验证：首次失败日志已核实；修复后的 CI 结果待确认。

### CI 二次修复
- run 48823679772: sdkmanager 未加入 PATH，退出码 127，仍未执行源码编译。
- 改用 setup-android 显式 packages 参数，避免默认 obsolete tools 包，同时配置成功后发布具名 APK。修复效果待构建验证。
