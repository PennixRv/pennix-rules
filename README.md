# Home Rules

通过一套 Docker Compose 运行 Proxy Rule Manager（PRM）、规则发布器和下载源站。PRM 聚合规则，发布器校验候选并切换当前批次，静态源站提供当前批次的公开文件。

## 部署

1. 在 `docker-compose.yml` 同目录将 `compose.env.example` 复制为权限为 `0600` 的 `.env`，填入镜像、部署路径、UID/GID、PRM 凭据和不冲突的网桥子网。生产设置 `RULES_HOST`、`PUBLISHER_INGRESS_IP`，使发布器通过反代局域网地址回读原 HTTPS 域名；本地合成验证可使用示例保留值并保持正式回读关闭。
2. 在私有配置目录提供 `sources.yaml`、`household-rules.yaml` 和 `probes.yaml`，结构参见 [examples](examples)。`sources.yaml` 声明规则上游、规则集、路由顺序、四库来源和自动更新策略。`household-rules.yaml` 是家庭增补规则。`probes.yaml` 的 `baseline`、`converged` 是路由探针，`guards` 声明必需的规则保护及作用范围，`geo` 声明四库用例。探针按域名或地址填写 `[Mihomo 匹配说明, 策略组]`。
3. 准备独立的 PRM 数据和发布状态目录，让发布进程可读写状态、只读配置。由现有部署迁移时保留 `state/current` 和 `.publish.lock` 的消费者路径。静态源站用同一 UID/GID 只读挂载状态。
4. 运行以下命令。空白 PRM 数据目录可由具备该目录写权限的维护者运行 `python3 -m prm_release seed --prm-data <现有PRM数据目录>` 初始化；已有数据继续按原配置或通过 `adopt-config` 核对后登记。不要将 PRM 数据路径挂进常驻发布器。

```sh
docker compose pull
docker compose config --quiet
docker compose run --rm --no-deps publisher python3 -m prm_release check-config
docker compose up -d
docker compose logs publisher
docker compose exec publisher python3 -m prm_release publish
```

示例部署在上海时间 `05:30` 到 `23:30` 每三小时检查一次。通过 `PUBLISH_TIMEZONE` 配置 IANA 时区，通过 `PUBLISH_CHECK_TIMES` 配置逗号分隔的 `HH:MM` 时段，更新 Compose 中的发布器后生效。恢复时只补最近到期且未执行的时段。重复的夏令时本地时段仅执行一次，跳过不存在的时段。`PUBLISH_SCHEDULE_ENABLED=0` 可暂停调度，手动 `publish` 仍可运行。输入和现役批次未变时跳过重复编译，每天至少做一次完整公网回读。临时网络错误在现役可确认且 PRM 空闲时重试一次。`state/last-scheduled.json` 保留最近定时结果，`state/last-check.json` 记录最近操作。首次需要 `linux/amd64` 的 Mihomo 时，发布器从官方发行版下载并核验已固定的摘要，然后在 NAS 发布状态中缓存。

回执里的 `public_readback_batch` 标记本次实际通过公网回读的批次。同输入可跳过重复编译，但每次成功的 `unchanged` 仍重新回读当前批次，不以当天旧成功代签。

Gemini 规则沿用原提供者及受保护后缀。迁移目标时，将该条规则和同一提供者的探针期望改为 `automatic_updates.roles.proxy`，经过审阅后再发布；保留对历史 `Gemini` 目标的读取。新目标发布前，确认订阅写者已能处理不含 Gemini 专组的规则批次。需要接回旧订阅写者时，先恢复旧规则和匹配的探针配置。

发布器按 PRM 作业 ID 等待结果，最多 480 秒。轮询遭遇临时传输错误时只继续读取原作业；请求结果未确认时，回执将 `prm_update_status` 记为 `unconfirmed`，不自动重发更新。PRM 结清且返回可核对的部分失败时，才按下述规则检查能否保留对应旧产物。

配置 PATCH 与作业 POST 均在发送前写入私有 `pending-prm-config.json`。PATCH 仍为旧值或 PRM 空闲不证明未发送；作业 ID 未落盘时也不得盲重发。已知作业只能回读该 ID 和原配置；`reconcile` 可结清已确认 PATCH／作业。原操作及槽位在现有意图中保留：已知终态失败先存失败回执，已结清但未发布记中断，均非零结束原槽、不自动补发；下一独立操作可继续。已发 POST 后的读取错误不以 75 重跑整个发布。未知、缺 ID、未识别终态或漂移返回非零并保留意图，需维护者核原生历史后恢复，不能删除标记解除阻塞。调度同时检查私有意图与正式切批的 `pending.json`，存在任一个都不推进槽位或补发；CLI 快捷路径同样不能绕过。

复用、冻结、晋升、恢复和回退旧批次前，必须按原 `manifest.assets` 核验完整资产。已有批次缺原清单或缺所需 `rule_inputs` 时拒绝相关操作，保留原文件，不按当前配置或当前字节补签。所有有基线的 `--reviewed` 都冻结未批准的实际上游输入，包括没有 `sources`／`advance` 的调用；旧、新引用的传递影响越界时列出必须点名的集合。仅同仓但未受影响的集合不扩大批准范围。本地已审编辑与上游推进分开，同字节换源仍采用新 `rule_inputs`，不被“无变化”快捷判断吞掉。

日常发布先尝试全部输入。只有能定位到已知集合或旧版可验证的同来源 Geo 输入时，才在重新校验后发布包含这些旧产物的统一批次。私有清单 `rule_inputs` 记录每个实际发布集合的来源，报告同时保留待审差异和保留的输入。`automatic_updates.roles` 将 `proxy`、`media`、`games` 映射到策略组名，将 `domestic_ip` 映射到直连集合名；可选 `apple` 声明独立且非内置的 Apple 策略组，省略时原行为不变。`automatic_updates` 还可声明 `proxy` 集合、`proxy_removals`、`services` 专用域根、`domestic_ip` 和 `deferred_direct` 区间。默认只接受可证明等价的变化。`domestic_ip` 仅允许经上一有效 `Country.mmdb` 整段核对为 `CN` 且由兜底进入直连的新增区间。

声明 `apple` 后，`proxy` 中的 Apple 集合仍可按普通代理增补规则自动维护，`services` 可将 Apple TV 集合限制在已声明域根内；原单精确域删除保护、竞争 IP 审查和专用 AI 保护继续生效。首次改目标或调整规则顺序仍须受审，不能靠新增角色跳过。示例使用合成域名；家庭镜像直连等实际例外通过私有输入及完整受审批次交付。

修改 `geo_sources` 中的来源定义后，运行 `check-config` 和 `stage`。核对候选报告及清单的来源、许可、版本与验证结果。反代如果配置了固定来源或许可响应头，协调其维护方在切换时更新并回读，再完成 `promote <batch>` 的公开验收。`publish` 发现未切换的新来源会报告待审并继续提供现役批次。批准切换后，同来源的新提交或新月份自动跟进。配置换源和独立的规则审阅分别生成候选。晋升时配置或现役批次已变化，需重新构建。回退至仍可用的旧来源时，同步恢复与该批次配套的私有配置。

从 `v0.1.5` 迁移时，先导入现用四库定义、现用自动放行组名及探针断言，并显式配置现用时区和时段。用新镜像和对应配置运行 `check-config` 后再切换发布器。公开路径、现役清单和 `.scheduled-slot` 标记均可沿用。检查命令只读取配置，在联网聚合和写状态前检查所需字段及引用。

经过人工审阅的规则变更使用 `stage --reviewed /data/config/expected.yaml`，再按报告中的批次运行 `promote <batch>`。私有参考包含当时的 `base` 批次与完整预期 `bundle`，后者包含 `rule-providers`、`rules`。从已知批次构建时固定其实际规则源版本并沿用四库。现役清单保留当时采用的探针，供候选与现役规则交叉验证。移除保护性域名或替换受保护集合时复用同一审阅入口。要采用已审阅的上游提交，另提供 `sources` 和 `advance`，分别按源标识明确 `[仓库, 完整提交]` 并按名称列出采用新版的集合。未点名集合仍用现役的有效来源。首次发布时，`base` 为空字符串，参考须提供 `sources`；四库须分别核实再分发许可后才能暂存。示例保留沿用中的 GeoSite 来源声明，不能用它代签从空白状态重新发布。预期规则应独立核对并保存在私有配置目录。

路由器应将公开文件请求转发到源站的 `/active/`，其中包括 `GeoSite.dat`、`GeoIP.dat`、`Country.mmdb`、`ASN.mmdb` 和 `rules/mihomo/<id>.yaml`。源站的 NAS 映射只允许 `ORIGIN_ALLOWED_IP` 访问，内部校验端口留在 Compose 网络。正式部署启用 `RULES_FORMAL_READBACK=1` 并将 `RULES_ORIGIN_URL` 指向正式 HTTPS 基地址。发布器从同一响应校验四库正文、来源链接、声明的许可和归属；反代维护者负责使这些标头与实际来源一致。这一核对不能替代许可审查。正式规则组名须为纯文字，原 Claude 规则使用默认代理。规则指向 `Gemini` 时，在 `probes.yaml` 的 `guards.gemini_suffixes` 中列出专用规则集和必须保留的域名后缀；普通自动采纳策略不得指向 ChatGPT 或 Gemini。规则发布中断后，`reconcile` 可在锁内检查并结清本次正式供件，不要求重新启动 PRM 作业。

## 验证

```sh
python3 .github/test_image_release.py
docker build -t home-rules:test .
docker run --rm home-rules:test python3 -m unittest -v
```

GitHub Actions 构建并测试源码，为 `v*` 标签发布对应的 GHCR 镜像。MIT 许可证覆盖本仓库的自有代码。PRM 镜像、Mihomo、外部规则和 Geo 数据均来自各自上游。

### GeoSite的来源声明不等于统一数据许可

现用`Loyalsoldier/v2ray-rules-dat`的仓库许可证为GPLv3；其README说明GeoSite基于`v2fly/domain-list-community`构建，并合入dnsmasq-china-list、GFWList及多种广告／跟踪列表。不能只据构建仓的LICENSE就把所有聚合数据填写为同一许可，也不能将本仓MIT用于这些产物。原始说明见`https://github.com/Loyalsoldier/v2ray-rules-dat#geositedat`和该仓`LICENSE`。

沿用的GeoSite定义中`license: null`表示聚合数据的统一再分发许可**尚未独立核实**，不是公有领域、无需归属或许可审查通过。现役清单仍记录准确来源、提交和下载URL；公开响应提供来源及说明链接并声明未经修改。该历史兼容值只允许沿用已核同一来源，不解除首次发布或换源的许可／审阅门禁。需要从空白部署或更换来源时，先核各输入的适用声明及类别兼容，不照抄示例取得许可。GeoIP与DB-IP的既有来源、许可链接和归属分别保留。

## 固定候选与同内容正式发行

合入main后，在既有Image工作流中对main执行`workflow_dispatch`。镜像检查通过后，发布`ghcr.io/pennixrv/pennix-rules:candidate-<完整40位提交>`，不创建正式版本，不覆盖不同内容的旧候选。现场验证绑定CI摘要中的不可变manifest和tested config。

全部必要整改、清理和现场验证完成后，在候选的准确main提交创建纯`vX.Y.Z`格式的annotated tag，正文只保留以下两个非空字段，各出现一次：

```text
Promote-Image: ghcr.io/pennixrv/pennix-rules@sha256:<完整manifest摘要>
Tested-Config: sha256:<完整config摘要>
```

有声明的工作流核候选完整提交、main祖先关系、OCI revision／来源、linux/amd64、manifest与config，拉取并检查原候选，**不重新构建**，再复制同一manifest为正式版本。目标已存在且相同可重入，不同内容拒绝；声明缺项、重复、跨仓或不匹配时停止，不回退普通构建。

没有提升声明的普通v标签继续原构建／检查／发布路径；轻量标签的提交正文不当作提升声明。镜像发行不代签规则批次发布或NAS采用，仍须原生维护、实际批次和四库正式读回。
