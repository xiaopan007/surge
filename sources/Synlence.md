# 按分类合并 SynlenceRule

上游为 [SynlenceLab/SynlenceRule 的 Surge 普通版分类](https://github.com/SynlenceLab/SynlenceRule/tree/main/Rules/Surge)（GPL-3.0）。原有 14 个分类分别合并上游对应的完整文件。保留原始来源和更新周期。按分流用途对应分类，同一分类可以接入多个名称不同的来源。独立产品和地区专用分类不自动归入其母公司或通用分类，不根据域名、关键词、网段或其他分类的覆盖情况筛选条目。只在同一个输出文件内去除格式规范化后相同的规则。不同分类可以包含相同条目。

| 生成器 | 接入的上游分类 |
|---|---|
| generate_ai_surge_rules.py | AI，见 [AI 维护说明](AI.md) |
| generate_service_surge_rules.py | Apple、Google、Microsoft、YouTube、PayPal、Telegram、Direct、Download、Mail、WeChat、Lan。Acceleratedirectsites 和 Publicdirectcdn 并入 direct |
| generate_global_surge_rules.py | Global、Proxy、ProxyGFWlist、GFW 和 Geolocation（上游原 Geolocation!cn）统一并入 Global |
| generate_tailscale_surge_rules.py | Tailscale，保留官方 DERP 动态列表 |

本地自定义基础规则位于 [local](local)。生成器从这些基础文件、原有动态来源和完整分类重新构建，避免上游删除的条目因读回旧输出而残留。Lan 的主机长度正则和 Geolocation 的数字重复范围使用等价写法，以免逗号被 Surge 解析为字段分隔符。

## 按输出文件核对来源

以下每行对应一个现有规则集。Synlence 一栏列出整份合并的分类。blackmatrix7 使用仓库保存的快照。Lan 仅接入 Synlence 的 Lan，未接入 LocalLan 和 LanSpecialApps。

| 输出 | Synlence | 其他来源 |
|---|---|---|
| Lan.list | Lan | 本地 Lan 基础规则 |
| direct.list | Direct、Acceleratedirectsites、Publicdirectcdn | 本地 direct 基础规则 |
| tailscale.list | Tailscale | 脚本固定规则、Tailscale 官方 DERP 节点 |
| Download.list | Download | 本地 Download 基础规则 |
| Mail.list | Mail | 本地 Mail 基础规则 |
| YouTube.list | YouTube | v2fly youtube、blackmatrix7 YouTube |
| Telegram.list | Telegram | v2fly telegram、blackmatrix7 Telegram、Sukka Telegram IP |
| WeChat.list | WeChat | 本地 WeChat 基础规则 |
| PayPal.list | PayPal | v2fly paypal、blackmatrix7 PayPal |
| AI.list | AI | merry AI、脚本补充规则、Sukka AI IP |
| Microsoft.list | Microsoft | v2fly microsoft、blackmatrix7 Microsoft |
| Apple.list | Apple | v2fly apple、blackmatrix7 Apple_All_No_Resolve |
| Google.list | Google | v2fly google、blackmatrix7 Google |
| Global.list | Global、Proxy、ProxyGFWlist、GFW、Geolocation | Loyalsoldier proxy、blackmatrix7 Global_All_No_Resolve、脚本补充规则 |

v2fly 来源沿用原有引用设置。Google 不展开 youtube，Microsoft 不展开 github，Apple 不展开 apple-intelligence。这些设置只影响 v2fly 的子分类引用，其他来源仍可能包含相同服务。

## 配置中的分流顺序

[仓库配置](../surge-peizhi.conf) 在 Direct 前将苹果地区检测主机交给 AI。不引入其他分类，也不为其他分类单独新增分流。其他重叠条目按配置顺序生效。

如果设备只订阅各个列表而使用独立配置，需要同步这处顺序才能得到相同路由。测试命令为 `python3 -m unittest discover -s scripts -p 'test_*.py'`。
