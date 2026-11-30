# 笔试提交材料

## 制作思路

以“付费订阅”为成本中心，以“账号—员工—设备”的使用关系实现资产归属。将工具权益与付费订阅拆开，避免ChatGPT和Codex同权益重复计费；共享费用按不同员工平均分摊，以整数分确保合计准确。管理员通过提醒发现疑似闲置、重复权益、离职仍有效订阅，结合负责人、处理说明及审计形成管理闭环。重点补充账号身份、第三方组织空间、独立浏览器配置文件和后端数据隔离边界。

## 制作过程

原始指令原文：00-original-conversation.md。需求与数据关系：01-design.md。用户重要补充和真实实施调整：02-development-log.md。后端实际测试输出：test-results.txt；前端构建输出：frontend-build.txt。浏览器检查结果及截图以 browser-verification.md 和 screenshots 中实际生成文件为准。

## 产物

源码：Vue 3 + Vite + TypeScript + Element Plus + ECharts / FastAPI + SQLAlchemy + SQLite。
GitHub：https://github.com/hx92586/ai-account-manager（私有，需要给予评审访问权限）。
本地：桌面/秋芝/AI Account Manager。启动与测试方法见 README。

## 建议录屏顺序（约3分钟）

1. 登录管理员，展示总览、两种币种、工具与成员分摊图。
2. 展示订阅权益与账号资产，说明ChatGPT/Codex同订阅只计一次。
3. 在使用关系中展示员工—账号—设备及独立浏览器配置文件。
4. 扫描提醒，展示重复权益、离职扣费、闲置及续费；编辑一项异常负责人和说明。
5. 为一名在职员工生成离职清单，展示共享密码提醒、权限回收和交接，强调外部操作人工完成。
6. 退出管理员，登录employee02@example.com，展示只看到本人账号设备并确认仍需使用。
7. 回到管理员展示审计、CSV和数据库备份。

录屏只有实际生成后才能作为最终产物提交，不能用脚本描述冒充视频。
