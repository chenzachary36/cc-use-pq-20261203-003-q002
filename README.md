# 转运接入边界审查

为非急救转运协作的网络管理员提供离线分区检查。使用者登记合成终端、隔离承诺和逐阶段配置，核对关键服务是否仍可用、公网预约侧是否始终隔离，以及观察者提供的快照有没有偏离审批。程序只处理本地文件及本地记录库，提交配置不会向设备发出网络请求。

## 运行与角色

使用固定的 Node.js 22.23.4、内置 SQLite 和 Node 测试框架。项目无第三方包。运行 `npm test` 执行检查，`npm run build` 检查所有 JavaScript 语法，`npm run acceptance` 通过公开命令完成一轮临时变更和账簿审计，`npm run migration` 用合成材料核对分阶段换址、旧地址再分配与晚到观察的历史归属，`npm start` 查看全部操作。

数据库和输入文件由受信的本地用户通过系统权限保护。记录中的操作者编号表示在该受控环境登记的业务职责。初始化需要拓扑、承诺和 `operators`（每项含 `id` 与 `role`）。设计者用 `network` 提交，安全审查员用 `safety` 复核，独立观察者用 `observer` 登记设备配置快照。事务避免两份已批准的变更并行覆盖。已办理历史可复核，命令不会自动应用配置。

## 配置格式和判断

拓扑对象有三个数组。分区 `zones` 包含 `id`、`network`（规范 IPv4 CIDR）、`edge`（边界设备）。端点 `endpoints` 包含 `id`、`zone`、`address`。设备 `devices` 包含 `id`、`active`、`peers`、`routes` 和 `rules`。邻接双向登记，路由指定 `network`、`via`、`metric`。

连接先按所在设备的首条匹配规则处理，没匹配到即由默认策略阻断。规则填写 `id`、`action`、`source`、`destination`，可选 `protocol`（tcp/udp）、`ports`（首末端口，含边界）、`track`。筛选侧可以包含 `zone`、`network` 或两者，空对象匹配所有。明确允许的 TCP 规则可以登记当前连接的返回流量，该许可只在见过去向请求的同一边界生效。UDP 承诺验证单向。

路由采用最长前缀，之后按最小 metric 选择；若仍有不同的等优先下一跳，报告无法唯一判断。不可达、环路和设备离线都不足以证明分区政策生效。规则位置、路由原因以及 TCP 返回路径都可查询。拓扑指纹忽略设备、端点、分区、路由集合的输入顺序，保留规则顺序。

通信承诺填写 `id`、`source`、`destination`、`protocol`、`port`、`kind`（required 或 isolated）、`reason`，可选 `returnPort`。每一侧用一个 `endpoint` 或 `zone`。分区承诺展开为所有登记端点组合。阶段验证还保留初始展开的关键组合，防止终端迁出后静默缩小覆盖。

## 办理与审计

方案包含 `id`、`base`（已认可拓扑指纹）、`reason`、`stages`。每阶段包含 `id`、`reason`、`operations`，每项操作填写 `kind`、`target` 和 `value`。支持替换设备规则、替换路由、启停设备、迁移端点，动作名见源码中的配置合同。阶段作为一个设备配置观察点，所有阶段均须通过方可批准。

`observe` 输入为 `step` 与完整 `topology`。必须从上一认可阶段继续，按新报告核对通信结果和预计指纹。配置偏离时暂停整份变更，`restore-report` 对照最后认可快照列出配置差异和受影响承诺。恢复文件包含 `topology`、`reason`，经独立审查后可清除暂停并重新登记其余变更。实际偏离快照在账簿里保留。

`coverage` 将有 `id`、`source`、`destination`、`protocol`、`ports`、`owner`、`purpose` 的合成服务清单与承诺对照，找出未覆盖、冲突及缺少服务登记的范围。 `evidence` 为登记过的拓扑对照只读观察。观察集有 `snapshot`、`from`、`until` 与 `observations`，每行记录 `id`、`from`、`to`、`protocol`、`port`、`signal`、`observedAt`。明确的 blocked 还需填写观察设备 `device`；no-response 显示为证据不足。所有时间均用带三位毫秒的 UTC 字符串。

`history` 按游标核对哈希连续性，可提供另处保管的锚点。 `verify` 复核已存方案、快照、授权与账簿之间的一致性。退出码 1 表示命令或输入失败，2 表示检查发现问题，0 表示命令已办理。预检不代替设备实际观测，无源时间或丢包不能证明隔离策略。示例只包含合成网络和服务标识。

## 分阶段换址与历史归属

车载终端更换接入网段时，旧地址可能短暂仍在通信、新地址随后可用，退役旧地址还可能交给另一台终端。工具把**逻辑终端**（跨快照保持不变的端点编号，例如 `car-one`）与**地址占用时间线**分开登记，绝不为了当前拓扑把两个地址临时绑成同一台车。

- `transition 记录库 网管 过渡文件`（别名 `register-transition`、`migrate`、`migration`）登记过渡。文件含 `id`、`terminal`（基线中的端点编号）、`base`（基线拓扑指纹）、`reason`、`oldAddress`、`newAddress`，可选 `oldZone`、`newZone`。登记时分别核对旧地址视图与“把该端点移到新地址”的视图，两个视图都满足原通信与隔离承诺才得到 `coexistPass` 和审查指纹；两个视图快照均留存。
- `approve-transition 记录库 安全审核员 过渡编号 [审查指纹]`（别名 `approve-migration`）由安全审查员批准；给出指纹时必须等于预检 `candidate`，且同一逻辑终端不能同时存在另一个已批准未交割的过渡。只有经此批准的同一终端，才在过渡期内按旧、新地址继续履行它原先的调度和隔离承诺。
- `handover 记录库 网管 过渡编号 交割文件`（别名 `confirm-handover`、`confirm-cutover`）确认交割。文件含精确到三位毫秒的 `cutoverAt`、交割后完整 `topology` 与 `reason`。交割快照必须把该终端放到批准的新地址和新分区、旧地址已无任何端点，且原承诺复核全部通过，状态才转为 `handed-over`。
- `assign-address 记录库 网管 旧地址领用文件`（别名 `claim-address`、`reassign-address`）登记释放旧地址被新终端合法领用。文件含 `id`、`address`、`terminal`、`endpoint`、`from`（精确生效时间）、`reason`、可选 `transition` 以及 `topology` 或已登记 `snapshot`。不指定过渡时，该地址也必须存在已交割的释放记录，且领用时间不早于交割点；领用快照须通过既有承诺复核。新终端不继承原终端的地址级许可：合成核对中的权利探针显示 `car-new` 到调度在边界被默认阻断。
- `transitions 记录库 [过渡编号]` 查看过渡与领用记录；`terminal 记录库 逻辑终端编号`（别名 `terminal-history`）扫描全部留存快照，返回该逻辑端点的地址绑定链、相关过渡与领用记录，持续使用同一逻辑终端的历史因此可查询。
- `attribute 记录库 归属观察清单`（别名 `attribution`）让观察员提交按地址记录的通信事实，并按**采集时实际归属**判明来源。每行含 `id`、`from`、`to`（必须是 IPv4 字面量）、`protocol`、`port`、`signal`、`observedAt`，明确 `blocked` 仍需填观察设备 `device`。来源时间可只到分钟（`YYYY-MM-DDTHH:MMZ`）、秒或完整毫秒，粗粒度时间展开为区间。结论有四种：`old-device`（交割前旧地址上的原终端）、`continued-terminal`（同一经批准逻辑终端使用新地址）、`new-device`（交割并再分配后领用旧地址的新终端）、`insufficient`（证据不足）。分钟/秒区间覆盖交割边界时一律判 `insufficient`，原因码 `minute_crosses_handover`，并列出边界与候选占用区间，但 `chosen` 为空——不会拿查询时的当前登记替历史选边；交割后、领用前的空档判 `ownership_gap`；`no-response` 仍为证据不足。归属明确的记录再用其归属区间对应的历史快照核对承诺预测，给出 `confirmed`、`drift`、`inconclusive` 或 `outside_contract`。

过渡与领用事件（`transition_proposed`、`transition_approved`、`handover_confirmed`、`address_assigned`）进入同一条哈希账簿；`verify` 双向核对表格状态、操作者职责、预检重算、事件链与时间线不变量（领用地址必须来自已交割过渡、领用时间不得早于交割点等）。过渡流程不改动既有方案的 `current` 指针：不带指纹的 `status`/`inspect` 仍呈现初始化基线，带指纹的 `inspect` 与 `evidence` 可核对交割、再分配等各历史快照，旧客户端的按终端端点与按快照查询行为保持不变。

`npm run migration` 运行 `examples/migration-check.js`：用合成材料走完“旧新地址短暂并用 → 10:20 分钟记录跨过 10:20:30 交割点 → 旧地址 11:00 再分配给另一台终端 car-new → 七份晚到观察相遇”，断言全部归属结论、原四条承诺在再分配快照上仍有效、继承探针被边界阻断，并打印现有 `status`、`inspect`、`evidence`、`terminal`、`verify` 客户端各自可见的内容。
