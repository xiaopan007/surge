# AI 分流维护

每天由 Update AI Surge Rules 拉取 [merry](https://github.com/onepiece-studio/merry/blob/main/Surge/AI.list) 和 [SynlenceRule](https://github.com/SynlenceLab/SynlenceRule/blob/main/Rules/Surge/AI/AI.list)（GPL-3.0）的域名。脚本保留本地补充规则，按域名边界合并并去重。仅用主机名识别服务，不使用进程兜底，也不需要解密 HTTPS。

[ai-domains.txt](ai-domains.txt) 限定可自动收录的范围。点开头的条目允许该域和它的子域，其他条目只允许精确主机。上游扩大匹配范围时，以本地限制为准。新服务默认列在 Actions 运行摘要中，确认专属于 AI 后再加入此文件。上游撤下的域名随下次生成移除，本地 EXTRA_RULES 和 HOST_PATTERNS 除外。

ChatGPT 语音使用 [Sukka](https://github.com/SukkaLab/ruleset.skk.moe/blob/master/List/ip/ai.conf)（AGPL-3.0）的 IPv4 网段并与 [OpenAI](https://openai.com/chatgpt-voice.json) 核对。存在差异时采用官方数据，官方地址不可达时保留镜像来源。Claude 使用[入站网段](https://platform.claude.com/docs/en/api/ip-addresses)和 AS399358。避免引入共享云 ASN。

共享登录和服务按仓库规则顺序归入 Microsoft、Apple、Google 或 Global。外部站点、搜索和软件更新即使由 AI 应用发起，也按目标地址分流。同一主机上混合的 AI 与普通请求不能仅凭域名区分。苹果地区检查、Google 登录和 GitHub 授权可能与模型请求使用不同出口。

手动更新时依次执行以下命令。Global 生成器会移除前序规则已覆盖的条目。

```sh
python3 scripts/generate_ai_surge_rules.py
python3 scripts/generate_global_surge_rules.py
python3 scripts/test_ai_rules.py
```
