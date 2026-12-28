# Changelog

## [0.2.0](https://github.com/compliance-framework/plugin-aws-elb/compare/v0.1.4...v0.2.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* the identity of target-health evidence and some verdicts change on the first run after the upgrade.
    - The target port is now part of the resource id, subject id and
    evidence UUID of target-health evidence. Every target with a port starts
    a new evidence stream and a new subject once, and filters on the old
    `resource_id` no longer match. The old streams are not removed.
    - Refused calls no longer count as management events. A load balancer
    whose only event was a refused `ModifyListener` now gets
    `management_events_missing`, and one whose only recent event was refused
    can get `management_event_stale`. A refused call without a user identity
    no longer gives `management_event_unattributable`. This changes verdicts
    only with `require_management_audit_events` on, which is off by default.
    - Certificate and rule priority changes now count as management events.
    They can clear `management_events_missing` and `management_event_stale`,
    and one without a user identity can give
    `management_event_unattributable`. This too changes verdicts only with
    `require_management_audit_events` on.
    - Successful load balancer deletions now reach the policies. This is
    unlikely to change a verdict in practice: an event is attached only to a
    load balancer that AWS still lists, and a deleted one should no longer
    be listed. It can matter only for `elbv2_asset_disposal` with
    `require_disposal_audit_events` on, which is off by default.
    - An absent health check threshold is `null` and no longer turned into
    `0`. AWS is not known to leave one out, so no verdict is expected to
    change for real target groups. Its API model marks both thresholds as
    optional, so custom policies should still handle `null`.

### Bug Fixes

* collect every event the policies judge, and keep absent thresholds and target ports apart ([#57](https://github.com/compliance-framework/plugin-aws-elb/issues/57)) ([72e8daa](https://github.com/compliance-framework/plugin-aws-elb/commit/72e8daae713d0b19a3fc5c19575174358ccbdcf9))
* **deps:** bump agent to v0.10.0 ([#54](https://github.com/compliance-framework/plugin-aws-elb/issues/54)) ([917844e](https://github.com/compliance-framework/plugin-aws-elb/commit/917844e192e1c1095187be948ecb712d299edf3e))
* **deps:** update aws-sdk-go-v2 monorepo ([#48](https://github.com/compliance-framework/plugin-aws-elb/issues/48)) ([f4d5a8d](https://github.com/compliance-framework/plugin-aws-elb/commit/f4d5a8da2c39da25035560a3a86b1bcebb3ed42b))
* **deps:** update aws-sdk-go-v2 monorepo ([#51](https://github.com/compliance-framework/plugin-aws-elb/issues/51)) ([83a5317](https://github.com/compliance-framework/plugin-aws-elb/commit/83a5317a6a3f6a07d897083a33d9383862ec56bc))
* **deps:** update aws-sdk-go-v2 monorepo ([#53](https://github.com/compliance-framework/plugin-aws-elb/issues/53)) ([b6e21cd](https://github.com/compliance-framework/plugin-aws-elb/commit/b6e21cd3397ccb1334739b90a259573b742170f8))
* **deps:** update aws-sdk-go-v2 monorepo ([#55](https://github.com/compliance-framework/plugin-aws-elb/issues/55)) ([7c6786e](https://github.com/compliance-framework/plugin-aws-elb/commit/7c6786e7958d391f0bbe68457357000e1eb8cbf9))
* **deps:** update aws-sdk-go-v2 monorepo ([#56](https://github.com/compliance-framework/plugin-aws-elb/issues/56)) ([fda5081](https://github.com/compliance-framework/plugin-aws-elb/commit/fda508195b1bcf848120594671d1a262794bb838))
* **deps:** update security fixes (gomod) [security] ([#52](https://github.com/compliance-framework/plugin-aws-elb/issues/52)) ([83f1380](https://github.com/compliance-framework/plugin-aws-elb/commit/83f1380282a0347c5203b445a56388e0571ad49f))

## [0.1.4](https://github.com/compliance-framework/plugin-aws-elb/compare/v0.1.3...v0.1.4) (2026-12-02)


### Bug Fixes

* **deps:** bump agent to v0.9.7 ([#47](https://github.com/compliance-framework/plugin-aws-elb/issues/47)) ([6afeed6](https://github.com/compliance-framework/plugin-aws-elb/commit/6afeed663911f29f83e80618cce628d9818ceb37))
* **deps:** update aws-sdk-go-v2 monorepo ([#35](https://github.com/compliance-framework/plugin-aws-elb/issues/35)) ([b6d938a](https://github.com/compliance-framework/plugin-aws-elb/commit/b6d938a0cd3b3b98c0f8d7bc06f0876b766544c3))
* **deps:** update aws-sdk-go-v2 monorepo ([#37](https://github.com/compliance-framework/plugin-aws-elb/issues/37)) ([0612fb3](https://github.com/compliance-framework/plugin-aws-elb/commit/0612fb38e009d0b7a4bbb3f55c1161dae2462cad))
* **deps:** update aws-sdk-go-v2 monorepo ([#38](https://github.com/compliance-framework/plugin-aws-elb/issues/38)) ([8f011fd](https://github.com/compliance-framework/plugin-aws-elb/commit/8f011fd392b8ec0472eb15122685b71a67446134))
* **deps:** update aws-sdk-go-v2 monorepo ([#40](https://github.com/compliance-framework/plugin-aws-elb/issues/40)) ([b8d9f5f](https://github.com/compliance-framework/plugin-aws-elb/commit/b8d9f5fb9170d6baf8772466b1971f40c508e3f9))
* **deps:** update aws-sdk-go-v2 monorepo ([#41](https://github.com/compliance-framework/plugin-aws-elb/issues/41)) ([a0a35ee](https://github.com/compliance-framework/plugin-aws-elb/commit/a0a35ee613886a68a9b6f9e89a9ef87074a5eb4a))
* **deps:** update aws-sdk-go-v2 monorepo ([#42](https://github.com/compliance-framework/plugin-aws-elb/issues/42)) ([9a9da42](https://github.com/compliance-framework/plugin-aws-elb/commit/9a9da42dc7cec6ed6a7a956ddb9ca8de543817b9))
* **deps:** update aws-sdk-go-v2 monorepo ([#43](https://github.com/compliance-framework/plugin-aws-elb/issues/43)) ([bd26fb3](https://github.com/compliance-framework/plugin-aws-elb/commit/bd26fb358e6cc577b7d0c824dc3cf7396134db8c))
* **deps:** update aws-sdk-go-v2 monorepo ([#44](https://github.com/compliance-framework/plugin-aws-elb/issues/44)) ([3c5567a](https://github.com/compliance-framework/plugin-aws-elb/commit/3c5567ac113a8235966290e4f218552710bc1f1d))
* **deps:** update aws-sdk-go-v2 monorepo ([#45](https://github.com/compliance-framework/plugin-aws-elb/issues/45)) ([2c56948](https://github.com/compliance-framework/plugin-aws-elb/commit/2c569484a8d2eeb265ab1f98151fec3477d71bc1))
* **deps:** update aws-sdk-go-v2 monorepo ([#46](https://github.com/compliance-framework/plugin-aws-elb/issues/46)) ([fc9e454](https://github.com/compliance-framework/plugin-aws-elb/commit/fc9e4541f8f9284636fba6c4fd429d1b13755b66))
* **deps:** update security fixes (gomod) [security] ([#39](https://github.com/compliance-framework/plugin-aws-elb/issues/39)) ([ead3c2d](https://github.com/compliance-framework/plugin-aws-elb/commit/ead3c2ded7d86017648988be003ea19fb04f23c9))

## [0.1.3](https://github.com/compliance-framework/plugin-aws-elb/compare/v0.1.2...v0.1.3) (2026-11-02)


### Bug Fixes

* **deps:** build with the go1.26.10 toolchain so Renovate can ship Go security fixes ([#29](https://github.com/compliance-framework/plugin-aws-elb/issues/29)) ([76aec5a](https://github.com/compliance-framework/plugin-aws-elb/commit/76aec5a3cb0d51a87e24b0fc867da521b0e9e2fb))
* **deps:** bump agent to v0.9.6 ([#34](https://github.com/compliance-framework/plugin-aws-elb/issues/34)) ([843a10d](https://github.com/compliance-framework/plugin-aws-elb/commit/843a10d6cd0800dee4d3ad3ea07c47d3c9000eb3))
* **deps:** update aws-sdk-go-v2 monorepo ([#33](https://github.com/compliance-framework/plugin-aws-elb/issues/33)) ([518cde3](https://github.com/compliance-framework/plugin-aws-elb/commit/518cde372ba26da5623dd0cc28b141f5e5e0cec7))

## [0.1.2](https://github.com/compliance-framework/plugin-aws-elb/compare/v0.1.1...v0.1.2) (2026-10-28)


### Bug Fixes

* **deps:** bump agent to v0.9.2 ([#20](https://github.com/compliance-framework/plugin-aws-elb/issues/20)) ([a041208](https://github.com/compliance-framework/plugin-aws-elb/commit/a0412089e7177c01f58e403a92c7b49275476825))
* **deps:** bump agent to v0.9.3, workflows to v1.7.0 ([#23](https://github.com/compliance-framework/plugin-aws-elb/issues/23)) ([864288e](https://github.com/compliance-framework/plugin-aws-elb/commit/864288ee9575f8ac6bab9a02b7b6efc5c5c13068))
* **deps:** bump agent to v0.9.4 ([#28](https://github.com/compliance-framework/plugin-aws-elb/issues/28)) ([b38522d](https://github.com/compliance-framework/plugin-aws-elb/commit/b38522de6f848194b73af322b41b3cbfefea0a17))
* **deps:** update aws-sdk-go-v2 monorepo ([#24](https://github.com/compliance-framework/plugin-aws-elb/issues/24)) ([44223ec](https://github.com/compliance-framework/plugin-aws-elb/commit/44223eccf840546713944f3aea3636c20103e52e))
* **deps:** update module github.com/aws/aws-sdk-go-v2/service/cloudtrail to v1.65.5 ([#25](https://github.com/compliance-framework/plugin-aws-elb/issues/25)) ([37818b7](https://github.com/compliance-framework/plugin-aws-elb/commit/37818b7f2bc3a5324a55e1634815957e53097c6c))
* **deps:** update module github.com/hashicorp/go-plugin to v1.8.0 ([#26](https://github.com/compliance-framework/plugin-aws-elb/issues/26)) ([87cd8b2](https://github.com/compliance-framework/plugin-aws-elb/commit/87cd8b23f284819a4ffcd99570d7ff2bcd977e9f))
* **deps:** update module golang.org/x/net to v0.62.0 [security] ([#27](https://github.com/compliance-framework/plugin-aws-elb/issues/27)) ([82c6003](https://github.com/compliance-framework/plugin-aws-elb/commit/82c60031a58d9276c0f51e577a81b7d07fde4c43))
* **deps:** update module google.golang.org/grpc to v1.83.2 [security] ([#21](https://github.com/compliance-framework/plugin-aws-elb/issues/21)) ([92c1ce9](https://github.com/compliance-framework/plugin-aws-elb/commit/92c1ce9388c93220a3e00de22e0b618c9c39c08c))

## [0.1.1](https://github.com/compliance-framework/plugin-aws-elb/compare/v0.1.0...v0.1.1) (2026-10-14)


### Bug Fixes

* **deps:** bump compliance-framework/agent to v0.9.1 ([#8](https://github.com/compliance-framework/plugin-aws-elb/issues/8)) ([aa63ba3](https://github.com/compliance-framework/plugin-aws-elb/commit/aa63ba3f8910e63058d6dc2d703d7f7ff4377f0e))
* **deps:** update security fixes (gomod) [security] ([#19](https://github.com/compliance-framework/plugin-aws-elb/issues/19)) ([baad6d9](https://github.com/compliance-framework/plugin-aws-elb/commit/baad6d928ca5d67951ab547b1a2a179a4e436fb2))
