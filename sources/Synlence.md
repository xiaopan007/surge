# 按分类合并 SynlenceRule

上游为 [SynlenceLab/SynlenceRule 的 Surge 普通版分类](https://github.com/SynlenceLab/SynlenceRule/tree/main/Rules/Surge)（GPL-3.0）。原有 14 个分类分别合并上游对应的完整文件。保留原始来源和更新周期。按分流用途对应分类，同一分类可以接入多个名称不同的来源。独立产品和地区专用分类不自动归入其母公司或通用分类，不根据域名、关键词、网段或其他分类的覆盖情况筛选条目。只在同一个输出文件内去除格式规范化后相同的规则。不同分类可以包含相同条目。

| 生成器 | 接入的上游分类 |
|---|---|
| generate_ai_surge_rules.py | AI，见 [AI 维护说明](AI.md) |
| generate_service_surge_rules.py | Apple、Google、Microsoft、YouTube、PayPal、Telegram、Direct、Download、Mail、WeChat、Lan。LocalLan 并入 Lan，Acceleratedirectsites 和 Publicdirectcdn 并入 direct |
| generate_global_surge_rules.py | Global、Proxy、ProxyGFWlist、GFW 和 Geolocation（上游原 Geolocation!cn）统一并入 Global |
| generate_tailscale_surge_rules.py | Tailscale，保留官方 DERP 动态列表 |

本地自定义基础规则位于 [local](local)。生成器从这些基础文件、原有动态来源和完整分类重新构建，避免上游删除的条目因读回旧输出而残留。Lan 的主机长度正则和 Geolocation 的数字重复范围使用等价写法，以免逗号被 Surge 解析为字段分隔符。

## 配置中的分流顺序

[仓库配置](../surge-peizhi.conf) 在 Direct 前将苹果地区检测主机交给 AI。不引入其他分类，也不为其他分类单独新增分流。其他重叠条目按配置顺序生效。

如果设备只订阅各个列表而使用独立配置，需要同步这处顺序才能得到相同路由。测试命令为 `python3 -m unittest discover -s scripts -p 'test_*.py'`。
