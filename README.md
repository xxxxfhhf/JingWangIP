# 净网 IP+ 0.2.1

一键查看本应用当前公网出口、公开 IP 风险、线路质量和 5 个公开网页的响应。适用于 Android 8.0 及以上。无需 Root，不建立 VPN，不读取账号、浏览历史或第三方应用流量。

## 安装和升级

已经安装 0.2.0 的用户可以直接覆盖安装 0.2.1。两个版本的包名均为 `com.jingwang.ip.monitor`，签名证书一致。无需卸载，已有记录、配置和直连参照沿用。更新完成后按需重新开启监控。

只有 0.1.0 测试包使用临时调试签名和包名 `com.jingwang.ip`。它可以保留用于查阅旧记录，净网 IP+ 不导入 0.1.0 的数据和密钥。请先停止 0.1.0 的后台监控，避免重复查询。配置分应用代理时，请确保把净网 IP+ 加入希望检测的线路。

| 版本 | versionCode | 签名证书 SHA-256 |
| --- | --- | --- |
| 0.1.0 调试版 | 1 | `7799c7b5a3768cf22a238d1cc3d110c81746c401488ec90dae275d23cd89cf2d` |
| 0.2.0 独立安装版 | 2 | `4bdf9e2c5ce3787632b35c2b170b134fc68d4192545e4cf208e847a71cebc682` |
| 0.2.1 解读版 | 3 | `4bdf9e2c5ce3787632b35c2b170b134fc68d4192545e4cf208e847a71cebc682` |

后续升级请保持新版应用 ID 和签名证书不变，递增 versionCode。签名别名为 `jingwangplus`。私钥、恢复码和业务密钥一律不得提交到 Git，仓库没有自动签名所需的私密材料。CI 的 debug 包有独立后缀 `.debug`，用于回归验证。

## 先读懂本次检测

首页提供四项独立结论，点任一项可直达对应诊断。0.2.0 保存的记录也能按新规则解读。旧记录无法证明当时哪些项目经过对照，因此只承认其中明确记录的重合项。

| 项目 | 提示的依据 | 解读范围 |
| --- | --- | --- |
| IP 纯净度 | 异常活动、疑似被入侵、近期滥用、举报、来源风险与网络类型 | 衡量可查到的出口信誉，共享出口的历史通常无法归因到个人 |
| 连接安全 | 本应用默认网络、TLS 握手、IPv4、IPv6 和解析器与直连参照的对照 | 报告重合、不同或无法对照。无法审计隧道实现、服务商日志或其他应用 |
| 线路质量 | HTTPS 响应、相邻耗时波动、Ping 回包 | 1 秒和 200 毫秒是本地体验提示阈值，分别用于响应和波动，不改变信誉判断 |
| 平台连通性 | HTTP 2xx、跳转、拒绝请求、限流、超时等 | 只测公开网页，不能从中推断账号可用性 |

例如 [ProxyCheck v3](https://proxycheck.io/api/) 给 Hosting 类型的基础风险值为 33。只有该来源同时返回机房标记或 Hosting 类型时才提示与该基础值一致。分数本身无法判断归因，禁止换算成纯净百分比、被盗概率或封号概率。较高优先级的风险证据会单独显示。

## 签名与仓库

Git 只记录应用 ID、证书指纹和构建方法。禁止将私钥库、解锁口令、密钥编码或两个签名备份 ZIP 提交到任何分支。请将私钥库和口令分开离线保管。若将来要自动签名，可在受保护的发布环境中用 [GitHub Actions Secrets](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets) 分别配置二进制密钥库的 Base64 值和密码，并限制凭据只允许经过审核的发布工作流读取。Base64 只是编码。当前 CI 不读取任何签名材料，保留离线签名。

## 怎么用

1. 连接 VPN，点「开始检测」。首次确认联网范围，可在设置单独关闭网页、解析器出口和 Ping 检测。手动检测重新查询情报。
2. 点「诊断」查看风险来源、IP 类型、归属、DNS、系统代理、可见默认路由、响应和证据。IPv4 优先，IPv4 不可用时查 IPv6。只评价明确标出的一个地址。
3. 若要比较直连，在自己确认处于直连时手动检测，并在「诊断」中保存直连参照。以后使用 VPN 时仅比较同一地址族和 DNS 解析器地址。相同的公共 DNS、缓存或共享网络都可能导致重合，不能由此确证泄漏。
4. 点「开启监控」后允许通知。默认每 5 分钟自动检测，可选 15、30 或 60 分钟。默认仅在系统将当前应用网络识别为 VPN 时自动联网。系统网络变化后等待 2 秒再复查。可从通知或应用内停止。后台存活受手机系统设置影响，进程终止后需重新开启。
5. 「记录」保留最近 100 条，支持筛选、详情、清空。右上角可以遮盖地址。移除密钥、直连参照、撤销授权和清空历史分别操作。

## 指标和隐私

- [ipify](https://www.ipify.org/) 返回出口地址。失败时尝试 [ipapi.is](https://ipapi.is/developers.html) 自查。对可用的主出口进行手动复采，出现同协议多地址时不计分。
- [ProxyCheck](https://proxycheck.io/api/) 的 0–100 风险值越低越好，VPN 和机房类型本身可能影响原始分。提示阈值为本应用展示规则。攻击历史、滥用标记和举报可能来自共用地址的其他使用者。服务有匿名额度，缺失、地址不匹配或错误不会当成 0。
- [ipapi.is](https://ipapi.is/developers.html) 和 [AbuseIPDB](https://docs.abuseipdb.com/) 可配置独立密钥。后者仅查询近 90 天记录，不上报。保留旧版的可选本地信誉算法，越高越好。两路有效情报齐全时，取 0.6 × (100 − 滥用置信度) + 0.4 × (有滥用标记为 0、无标记为 100)，舍去小数。缺少任一项时只展示已知数据。
- 同一出口的成功情报在内存中复用 30 分钟，匿名 ipapi.is 基本信息最多 120 分钟。密钥更新会使旧缓存失效。密钥由 Android Keystore 保护的 AES-GCM 加密，查询时仅放入对应服务的 HTTPS 请求头，历史记录不含密钥。应用禁用备份并排除数据库和首选项迁移。
- 手动检测按同一出口最多 3 次 HTTPS 响应的中位数与相邻耗时绝对差均值计算延迟和波动。另向固定的 1.1.1.1 发送 4 次 Ping，完全无回包时保留未知。DNS 采样通过系统解析 whoami.akamai.net，可能受缓存影响。
- Claude、ChatGPT、Gemini、GitHub、Google 仅检查公开主页响应，不携带账号、不跟随跳转。诊断请求会向相应服务暴露应用公网出口。结果不能反映特定账号是否可用，也无法代表所有应用的出口或自动切换第三方 VPN 节点。

## 构建

使用 JDK 17、Gradle 8.9、Android SDK 35、Build Tools 35.0.0。工程没有 Gradle wrapper。

```sh
gradle :app:testDebugUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease
```

在本机私密环境中，核对已有证书指纹，再签名。命令行交互输入密码。

```sh
zipalign -f -p 4 app/build/outputs/apk/release/app-release-unsigned.apk aligned.apk
apksigner sign --ks "$JINGWANG_KEYSTORE" --ks-key-alias jingwangplus --out JingWangIP-Plus-v0.2.1.apk aligned.apk
apksigner verify --verbose --print-certs JingWangIP-Plus-v0.2.1.apk
```

回归证据和已知限制见 [CHANGELOG.md](CHANGELOG.md)。
