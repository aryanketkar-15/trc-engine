# TARA report - UC-01

Approved threats: 5 | scored: 5 | not yet scored: 0
Risk: High 3, Medium 2, Low 0 | to reduce (security requirements): 5 | residual risk items: 0

## AS-10

| # | Threat | STRIDE | Impact | Feasibility | Risk | Treatment | Residual | Resistance (JIL / SESIP / EAL) |
|---|---|---|---|---|---|---|---|---|
| 1 | THR-PATH-90B22B67-001 | Tampering | Major | Low | Medium | Reduce | Low | Moderate: High / SESIP 4 / EAL4+ |

## AS-11

| # | Threat | STRIDE | Impact | Feasibility | Risk | Treatment | Residual | Resistance (JIL / SESIP / EAL) |
|---|---|---|---|---|---|---|---|---|
| 1 | THR-PATH-CB0693CF-005 | Spoofing | Major | High | High | Reduce | Medium | Moderate: High / SESIP 4 / EAL4+ |

## AS-3

| # | Threat | STRIDE | Impact | Feasibility | Risk | Treatment | Residual | Resistance (JIL / SESIP / EAL) |
|---|---|---|---|---|---|---|---|---|
| 1 | THR-PATH-85B033BC-006 | Spoofing | Major | Low | Medium | Reduce | Low | Moderate: High / SESIP 4 / EAL4+ |

## AS-8

| # | Threat | STRIDE | Impact | Feasibility | Risk | Treatment | Residual | Resistance (JIL / SESIP / EAL) |
|---|---|---|---|---|---|---|---|---|
| 1 | THR-PATH-6B4A95AA-002 | InformationDisclosure | Severe | High | High | Reduce | Medium | Moderate: High / SESIP 4 / EAL4+ |

## AS-9

| # | Threat | STRIDE | Impact | Feasibility | Risk | Treatment | Residual | Resistance (JIL / SESIP / EAL) |
|---|---|---|---|---|---|---|---|---|
| 1 | THR-PATH-DFF775A6-003 | InformationDisclosure | Major | High | High | Reduce | Medium | Moderate: High / SESIP 4 / EAL4+ |

## Security requirements needed (treatment: Reduce)

- THR-PATH-90B22B67-001
- THR-PATH-CB0693CF-005
- THR-PATH-85B033BC-006
- THR-PATH-6B4A95AA-002
- THR-PATH-DFF775A6-003

## Required protection level

| Scope | Attacker class | JIL | Assurance | SESIP | CC EAL |
|---|---|---|---|---|---|
| AS-1 | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| AS-10 | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| AS-11 | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| AS-2 | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| AS-3 | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| AS-5 | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| AS-7 | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| AS-8 | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| AS-9 | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| Product | Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |

## Asset coverage

| Asset | Name | Approved threats | Note |
|---|---|---|---|
| AS-1 | user credentials, guest keys and access policies | 0 | no approved threat and none was rejected: it was not analysed in this use case, or nothing was generated. Check the run |
| AS-2 | access events | 0 | no approved threat and none was rejected: it was not analysed in this use case, or nothing was generated. Check the run |
| AS-3 | device keys and pairing info | 1 | - |
| AS-4 | unlock request and auth token | 0 | no approved threat and none was rejected: it was not analysed in this use case, or nothing was generated. Check the run |
| AS-5 | user ID and nonce | 0 | no approved threat and none was rejected: it was not analysed in this use case, or nothing was generated. Check the run |
| AS-6 | nonce, MAC and key ID | 0 | no approved threat: 1 scenario(s) were rejected or discarded by the reviewer. Add a scenario of your own, or record why no threat applies |
| AS-7 | result and timestamp | 0 | no approved threat and none was rejected: it was not analysed in this use case, or nothing was generated. Check the run |
| AS-8 | permissions and validity | 1 | - |
| AS-9 | event, user ID and result | 1 | - |
| AS-10 | device keys | 1 | - |
| AS-11 | user ID | 1 | - |

## Residual risk (accepted, shared or avoided)

- none

## Versions

State 15; ratings v1; rules v2; knowledge base kb-2300-31033c66edc7.
