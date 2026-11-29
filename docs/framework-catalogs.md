# Framework catalogs

Checked on 29 November 2026. This note records the published size and the grouping of each framework the collection can select, the pages those figures come from, and the gap between those catalogs and the Linux policy files in this repository.

A figure below is included only when a publisher states it, or when it was counted from a publisher's own document. Where a second reading was needed, the note says so. This collection does not implement the full catalog of any framework.

## Confirmation log

These pages were opened again on 29 November 2026 before this note was committed.

| Claim | Result of the repeat check |
| --- | --- |
| CIS Controls v8 and v8.1 contain 153 safeguards | The CIS Implementation Groups page still says there are 153 safeguards in v8 and v8.1. |
| PCI-DSS v4.0.1 adds and removes no requirements | The PCI SSC post of 11 June 2024 still says there are no additional or deleted requirements, and that v4.0 retired on 31 December 2024. |
| NIST SP 800-53 Release 5.2.0 is dated 27 August 2025 and adds three control entries | The NIST change summary and the NIST news post still say that. The precise identifiers are SA-15(13), SA-24, and SI-02(07). |
| The active NIST catalog used by FedRAMP has 1,014 controls | The FedRAMP Rev 5 control reference still says 1,014 active controls and enhancements, catalog 5.2.0. |
| Ubuntu 24.04 STIG V1R7 has 195 rules | A public index of that guide still says 195 rules, released 30 September 2026, 17 high, 161 medium, and 17 low. |

Two repeat fetches did not succeed. The HIPAA matrix and the NIS2 annex counts below come from the official documents retrieved earlier the same day. The eCFR appendix returned HTTP 403 on the repeat fetch. The EUR-Lex page for Regulation 2024/2690 timed out on the repeat fetch. Those two counts are marked as counted from the retrieved text, not as a number printed by the publisher.

## How a total is counted

Each publisher uses a different unit.

| Framework | Unit that the total counts | Latest two releases in this collection |
| --- | --- | --- |
| CIS Controls | 18 controls, containing safeguards | 8.1, then 8 |
| DISA STIGs | Rules inside one product guide, each marked CAT I, CAT II, or CAT III | Compilation years 2026 and 2025. Those years are not STIG version numbers. |
| NIST SP 800-53 | Base controls and enhancements, in 20 families | 5.2.0, then 5.1.1 |
| PCI-DSS | 12 principal requirements, with detailed requirements under them | 4.0.1, then 4.0 |
| HIPAA Security Rule | Standards and implementation specifications in 45 CFR 164 Subpart C | 164-current, then the January 2025 proposal |
| NIS2 | 10 measures in Article 21(2), and numbered annex points for a subset of entities | 2024/2690, then 2022/2555 |

Adding those totals together does not produce a coverage number. A CIS safeguard, a NIST control, a PCI requirement, a HIPAA specification, a NIS2 annex point, and a DISA rule are not the same object.

## CIS Controls

Publisher: Center for Internet Security.

Current release: v8.1, June 2024. Previous release kept here: v8, May 2021.

Official size, stated by CIS:

- 18 controls.
- 153 safeguards in v8 and again in v8.1. v8.1 did not add or remove a safeguard.
- Implementation Group 1 has 56 safeguards. IG2 adds 74, for 130 in total. IG3 adds 23, for all 153.

v8.1 retags safeguards with the NIST Cybersecurity Framework 2.0 functions, including Govern. That tag is not a nineteenth control.

The 18 controls are the groups a CIS policy belongs to:

| Control | Name | Safeguards | In IG1 | In IG2, cumulative |
| --- | --- | ---: | ---: | ---: |
| 1 | Inventory and Control of Enterprise Assets | 5 | 2 | 4 |
| 2 | Inventory and Control of Software Assets | 7 | 3 | 6 |
| 3 | Data Protection | 14 | 6 | 12 |
| 4 | Secure Configuration of Enterprise Assets and Software | 12 | 7 | 11 |
| 5 | Account Management | 6 | 4 | 6 |
| 6 | Access Control Management | 8 | 5 | 7 |
| 7 | Continuous Vulnerability Management | 7 | 4 | 7 |
| 8 | Audit Log Management | 12 | 3 | 11 |
| 9 | Email and Web Browser Protections | 7 | 2 | 6 |
| 10 | Malware Defenses | 7 | 3 | 7 |
| 11 | Data Recovery | 5 | 4 | 5 |
| 12 | Network Infrastructure Management | 8 | 1 | 7 |
| 13 | Network Monitoring and Defense | 11 | 0 | 6 |
| 14 | Security Awareness and Skills Training | 9 | 8 | 9 |
| 15 | Service Provider Management | 7 | 1 | 4 |
| 16 | Application Software Security | 14 | 0 | 11 |
| 17 | Incident Response Management | 9 | 3 | 8 |
| 18 | Penetration Testing | 5 | 0 | 3 |
| Total |  | 153 | 56 | 130 |

CIS publishes the 153, the 56, and the 130. The per-control split is a reading of the CIS Controls Navigator that adds back to those three official totals. Two independent readings agree. The safeguard sentences themselves stay in the CIS document.

A CIS Benchmark is a different publication. It is a configuration guide for one product. It is not these 153 safeguards.

Sources:

- [CIS Implementation Groups](https://www.cisecurity.org/controls/implementation-groups)
- [CIS Controls v8.1](https://www.cisecurity.org/controls/v8-1)
- [CIS Controls v8 announcement, 18 May 2021](https://www.cisecurity.org/about-us/media/press-release/center-for-internet-security-cis-releases-cis-controls-v8-to-reflect-evolving-technology-threats)
- [CIS, IG2](https://www.cisecurity.org/controls/implementation-groups/ig2)
- [CIS, IG3](https://www.cisecurity.org/controls/implementation-groups/ig3)

## NIST SP 800-53

Publisher: NIST.

Current release: 5.2.0, 27 August 2025. Previous release kept here: 5.1.1.

NIST's own change summary says Release 5.2.0 adds three entries that are not in any SP 800-53B baseline:

- SA-15(13), Logging Syntax
- SA-24, Design for Cyber Resiliency
- SI-02(07), Root Cause Analysis

It also revises the requirement text of SI-07(12). Discussion text changes on SA-04, SA-05, SA-08(14), SI-02, and SI-02(05) do not change the requirement. SP 800-53B baselines are unchanged in 5.2.0.

The catalog has 20 families: AC, AT, AU, CA, CM, CP, IA, IR, MA, MP, PE, PL, PM, PS, PT, RA, SA, SC, SI, and SR. Those family codes are the groups a NIST policy belongs to.

FedRAMP's control reference, read on 29 November 2026, says the active set of catalog 5.2.0 contains 1,014 controls and enhancements. Withdrawn entries are excluded. The family counts on that page are:

| Family | Active controls and enhancements |
| --- | ---: |
| AC Access Control | 131 |
| AT Awareness and Training | 15 |
| AU Audit and Accountability | 56 |
| CA Assessment, Authorization, and Monitoring | 25 |
| CM Configuration Management | 56 |
| CP Contingency Planning | 49 |
| IA Identification and Authentication | 59 |
| IR Incident Response | 40 |
| MA Maintenance | 28 |
| MP Media Protection | 20 |
| PE Physical and Environmental Protection | 51 |
| PL Planning | 11 |
| PM Program Management | 37 |
| PS Personnel Security | 17 |
| PT PII Processing and Transparency | 21 |
| RA Risk Assessment | 22 |
| SA System and Services Acquisition | 108 |
| SC System and Communications Protection | 139 |
| SI System and Information Integrity | 102 |
| SR Supply Chain Risk Management | 27 |
| Total | 1,014 |

NIST does not print a single "total controls" line on the Release 5.2.0 announcement. A second reading of the same OSCAL catalog reports 324 base controls and 872 enhancements, 1,196 records, of which 182 are withdrawn. Subtracting the FedRAMP active count from 1,196 leaves 182, and the same remainder appears family by family. Treat 1,014 as the confirmed active total. Treat 324, 872, and 1,196 as a reconciled reading of the OSCAL file, not as a sentence NIST printed.

Release 5.1.1 is that catalog without the three entries NIST lists as new. The derived size is 323 base controls, 870 enhancements, 1,193 records, and 1,011 active. The delta is from NIST's change table. The absolute 5.1.1 total was not counted from a separate 5.1.1 file for this note.

Sources:

- [NIST news, 27 August 2025](https://www.nist.gov/news-events/news/2025/08/nist-revises-security-and-privacy-control-catalog-improve-software-update)
- [NIST CSRC notice, 27 August 2025](https://csrc.nist.gov/news/2025/nist-releases-revision-to-sp-800-53-controls)
- [Summary of changes, Release 5.2.0](https://csrc.nist.gov/files/projects/Risk-Management/800-53%20Comment%20Site/SP800-53-r5.2.0-changes.pdf)
- [OSCAL catalog 5.2.0](https://github.com/usnistgov/oscal-content/blob/main/nist.gov/SP800-53/rev5/yaml/NIST_SP-800-53_rev5_catalog.yaml)
- [FedRAMP Rev 5 control reference](https://www.fedramp.gov/2026/reference/controls/)

## PCI-DSS

Publisher: PCI Security Standards Council.

Current release: v4.0.1, June 2024. Previous release kept here: v4.0, March 2022. PCI SSC retired v4.0 on 31 December 2024.

The standard states 12 principal requirements in six objectives. v4.0.1 changes formatting and clarifies intent. PCI SSC says it adds no requirement and deletes no requirement.

| Objective | Requirements |
| --- | --- |
| Build and maintain a secure network and systems | 1. Install and maintain network security controls. 2. Apply secure configurations to all system components. |
| Protect account data | 3. Protect stored account data. 4. Protect cardholder data with strong cryptography during transmission over open, public networks. |
| Maintain a vulnerability management program | 5. Protect all systems and networks from malicious software. 6. Develop and maintain secure systems and software. |
| Implement strong access control measures | 7. Restrict access to system components and cardholder data by business need to know. 8. Identify users and authenticate access to system components. 9. Restrict physical access to cardholder data. |
| Regularly monitor and test networks | 10. Log and monitor all access to system components and cardholder data. 11. Test security of systems and networks regularly. |
| Maintain an information security policy | 12. Support information security with organizational policies and programs. |

The 12 requirements are the groups a PCI policy belongs to. Detailed requirements, testing procedures, and Appendices A1, A2, and A3 sit under them. PCI SSC does not print one sub-requirement total. This note does not adopt a third-party leaf count.

Sources:

- [PCI SSC, 11 June 2024](https://blog.pcisecuritystandards.org/just-published-pci-dss-v4-0-1)
- [PCI-DSS v4.0.1, Requirements and Testing Procedures](https://www.pcisecuritystandards.org/document_library/)

The June 2024 text used to confirm the 12 requirement names was the copy at `https://www.middlebury.edu/sites/default/files/2025-01/PCI-DSS-v4_0_1.pdf`. The PCI SSC document library is the publisher's own location for that file.

## HIPAA Security Rule

Publisher: U.S. Department of Health and Human Services. The binding text is 45 CFR Part 164 Subpart C.

Current text kept here: the rule in force, labeled `164-current`. Second document kept here: the Notice of Proposed Rulemaking published at 90 FR 898 on 6 January 2025. That proposal is not the rule in force.

Appendix A to Subpart C is the security-standards matrix. Counted from the regulation text retrieved on 29 November 2026:

- 9 administrative standards, 4 physical standards, and 5 technical standards. That is 18 standards.
- 36 named implementation specifications under those standards.
- 14 of the 36 are required. 22 are addressable.

Addressable means the entity implements the specification, or documents why it does not and implements an equivalent alternative. It does not mean optional.

The groups are the safeguard class and, under that, the standard:

| Class | Standards |
| --- | --- |
| Administrative, 164.308 | Security management process. Assigned security responsibility. Workforce security. Information access management. Security awareness and training. Security incident procedures. Contingency plan. Evaluation. Business associate contracts and other arrangements. |
| Physical, 164.310 | Facility access controls. Workstation use. Workstation security. Device and media controls. |
| Technical, 164.312 | Access control. Audit controls. Integrity. Person or entity authentication. Transmission security. |

Section 164.314 covers organizational requirements, including business associate contracts. Section 164.316 requires the policies and procedures to be documented, retained for six years, made available, and updated. Those two sections sit outside the 18-by-36 matrix.

The January 2025 proposal would remove the required and addressable distinction. HHS does not publish a replacement count of specifications. The proposal describes a technology asset inventory and network map at least every 12 months, notice when access ends within 24 hours, and written procedures to restore certain systems and data within 72 hours.

A repeat fetch of the eCFR appendix on the evening of 29 November 2026 returned HTTP 403. The count above is from the successful retrieval earlier that day, checked against the implementation-specification labels in the regulation text.

Sources:

- [45 CFR 164 Subpart C](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C)
- [Appendix A, Security Standards: Matrix](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/appendix-Appendix%20A%20to%20Subpart%20C%20of%20Part%20164)
- [HHS summary of the Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html)
- [HHS fact sheet on the January 2025 proposal](https://www.hhs.gov/hipaa/for-professionals/security/hipaa-security-rule-nprm/factsheet/index.html)
- [Federal Register, 90 FR 898](https://www.federalregister.gov/documents/2025/01/06/2024-30983/hipaa-security-rule-to-strengthen-the-cybersecurity-of-electronic-protected-health-information)

## NIS2

Publisher: European Union.

Current detailed text kept here: Commission Implementing Regulation (EU) 2024/2690 of 17 October 2024. Previous text kept here: Directive (EU) 2022/2555.

Article 21(2) of the directive lists 10 measures. The article says the measures shall include at least these, so the list is a floor, not a closed catalog. The 10 measures are the groups for the directive:

| Point | Measure |
| --- | --- |
| (a) | Policies on risk analysis and information system security |
| (b) | Incident handling |
| (c) | Business continuity, including backup management and disaster recovery, and crisis management |
| (d) | Supply-chain security |
| (e) | Security in network and information systems acquisition, development and maintenance, including vulnerability handling and disclosure |
| (f) | Policies and procedures to assess the effectiveness of the cybersecurity risk-management measures |
| (g) | Basic cyber hygiene practices and cybersecurity training |
| (h) | Policies and procedures regarding the use of cryptography and, where appropriate, encryption |
| (i) | Human-resources security, access-control policies and asset management |
| (j) | Multi-factor authentication or continuous authentication, secured voice, video and text communications, and secured emergency communications, where appropriate |

Regulation 2024/2690 applies to DNS service providers, TLD name registries, cloud computing services, data centre services, content delivery networks, managed service providers, managed security service providers, online marketplaces, online search engines, social networking platforms, and trust service providers. Other essential and important entities remain on the directive's 10 measures. Member states set the national measures for the sectors that are outside this regulation.

The regulation's own groups are the 13 sections of its Annex. Counted from the official annex tables retrieved on 29 November 2026, those sections contain 159 numbered points:

| Annex section | Subject | Points |
| --- | --- | ---: |
| 1 | Policy on the security of network and information systems | 8 |
| 2 | Risk management policy | 11 |
| 3 | Incident handling | 22 |
| 4 | Business continuity and crisis management | 14 |
| 5 | Supply chain security | 7 |
| 6 | Acquisition, development and maintenance | 31 |
| 7 | Assessing the effectiveness of the measures | 3 |
| 8 | Basic cyber hygiene and training | 8 |
| 9 | Cryptography | 3 |
| 10 | Human resources security | 10 |
| 11 | Access control | 21 |
| 12 | Asset management | 12 |
| 13 | Environmental and physical security | 9 |
| Total |  | 159 |

The repeat fetch of the EUR-Lex page timed out. The 159 is a count of the numbered annex rows in the HTML retrieved earlier that day. The section totals add to 159. ENISA's guidance names the same 13 sections.

Sources:

- [Directive (EU) 2022/2555](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32022L2555)
- [Regulation (EU) 2024/2690](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ:L_202402690)
- [ENISA technical implementation guidance, version 1.0](https://www.enisa.europa.eu/sites/default/files/2025-06/ENISA_Technical_implementation_guidance_on_cybersecurity_risk_management_measures_version_1.0.pdf)

## DISA STIGs

Publisher: Defense Information Systems Agency.

A STIG is a product guide. DISA does not publish one policy with one version number and one rule total. The public library is a quarterly compilation. The readme dated 30 September 2026 says the compilation excludes draft and sunset documents, and it does not state a rule total. There is a public compilation and a separate compilation that requires a Department of War credential.

Inside one guide, DISA categorizes each rule by severity:

| Category | Meaning |
| --- | --- |
| CAT I | High |
| CAT II | Medium |
| CAT III | Low |

Those three categories are the groups a DISA rule belongs to. They are not 18 families. A rule also carries a group identifier, a rule identifier, and often a NIST SP 800-53 control and a CCI. The severity is a property of that rule in that guide. Copying a severity onto a different check, or onto a different product, is not a DISA result.

The guides that match the operating systems in this collection's scope, as read from public indexes on 29 November 2026:

| Guide | Version | Released | Rules | Severity |
| --- | --- | --- | ---: | --- |
| Canonical Ubuntu 24.04 LTS | V1R7 | 30 September 2026 | 195 | 17 high, 161 medium, 17 low |
| Canonical Ubuntu 22.04 LTS | V2R10 | 30 September 2026 | 191 | 16 high, 158 medium, 17 low |
| Red Hat Enterprise Linux 9 | V2R10 | 30 September 2026 | 445 | 29 high, 401 medium, 15 low |
| Red Hat Enterprise Linux 10 | V1R3 | 30 September 2026 | 435 | 31 high, 399 medium, 5 low |
| Microsoft Windows 11 | V2R11 | 30 September 2026 | 257 | 27 high, 215 medium, 15 low |
| Microsoft Windows Server 2025 | V1R4 | 30 September 2026 | 291 | 31 high, 249 medium, 11 low |
| Microsoft Windows Server 2022 | V2R11 | 30 September 2026 | 277 | confirmed as 277 rules on one index; the severity split was not re-counted for this note |
| Apple macOS 15 Sequoia | V1R8 | 30 September 2026 | 160 | 11 high, 147 medium, 2 low |
| Apple macOS 26 Tahoe | V1R4 | 30 September 2026 | 160 | 13 high, 145 medium, 2 low |

Ubuntu 24.04 V1R7 was opened again the same evening and still showed 195 rules. The other rows were read earlier that day from Cyber Trackr, and the Ubuntu, RHEL 9, Windows 11, and macOS rows also appeared with the same rule counts on a second public index.

One public index of the current library listed 1,103 titles. Adding that index's rule column produced 64,565. That sum is not a DISA publication, and it mixes every product. An entity applies the guide for the product it runs.

The labels `2026` and `2025` in this repository are compilation years. They are not V1R7 or any other STIG release identifier.

Sources:

- [SRG/STIG library readme, 30 September 2026](https://dl.dod.cyber.mil/wp-content/uploads/stigs/pdf/U_STIG_Library-zip_Readme_V2R2.pdf)
- [Public STIG library](https://public.cyber.mil/stigs/)
- [Ubuntu 24.04 LTS STIG V1R7, public index](https://cyber.trackr.live/stig/Canonical_Ubuntu_24.04_LTS/1/7)
- [RHEL 9 STIG, second index](https://stigui.com/stigs/RHEL_9_STIG/Public)

## What this repository loads

The policy files under `policies/` are a Linux technical subset written for this collection. They are not the catalogs above. Counts of files in the tree when this note was written:

| Selected release | Official unit | Files loaded for that release |
| --- | --- | ---: |
| CIS Controls 8.1 | 153 safeguards | 100 |
| CIS Controls 8 | 153 safeguards | 99 |
| DISA, compared with Ubuntu 24.04 STIG V1R7 | 195 rules | 98 |
| NIST SP 800-53 5.2.0 | 1,014 active controls | 104 |
| NIST SP 800-53 5.1.1 | 1,011 active controls, derived | 102 |
| PCI-DSS 4.0.1 | 12 principal requirements | 90 |
| PCI-DSS 4.0 | 12 principal requirements | 89 |
| HIPAA rule in force | 36 implementation specifications | 22 |
| HIPAA January 2025 proposal | No published replacement total | 25 |
| NIS2 Regulation 2024/2690 | 159 annex points, for 11 digital entity types | 20 |
| NIS2 Directive 2022/2555 | 10 measures | 18 |

One of the files in each larger release is the host firewall default. The rest are host settings: SSH, kernel parameters, file mode and owner, passwords, audit rules, packages, processes, and items that a person must record because the host has nothing to read. A pass on this tree is a pass on these files. It is not a pass on 153 CIS safeguards, 1,014 NIST controls, the PCI-DSS standard, the HIPAA Security Rule, a DISA STIG, or NIS2.

## How a file is filed

Every policy file carries `framework`, `version`, `category`, `category_title`, and `category_source`. The category id is one of the publisher's own groups listed above. `category_source: catalog` means this collection chose that group for the check. `category_source: stig` means the category is the severity printed on a cited DISA rule, and `reference` holds that rule id.

The placement is one group per check:

| Check | CIS | NIST | PCI | HIPAA | NIS2 directive | NIS2 2024 annex |
| --- | --- | --- | --- | --- | --- | --- |
| Wireless hardware review | 1 |  |  |  |  |  |
| Package installed or absent, including file-integrity software | 2 | CM, except file-integrity and update packages in SI | 2, sudo package in 7 |  |  |  |
| Host firewall, network sysctl, SSH ciphers and MACs | 4 | SC | 1 for the firewall, 4 for ciphers and MACs, 2 for other sysctl | Transmission security, except kernel address layout in Integrity | (g) | 8 |
| Remaining host configuration: mounts, modules, banners, file mode, sticky bit, umask | 4 | CM for mounts, modules, banners, umask, and sticky bit; AC for file mode and owner | 2 | Access control |  |  |
| Accounts, password limits, PAM | 5 | IA | 8 | Person or entity authentication | (i) | 11 |
| SSH login method and sudo | 6 | IA for SSH login, AC for sudo | 8 for SSH login, 7 for sudo | Access control for direct root login; authentication for password SSH | (j) | 11 |
| Audit rules, logging, time sync | 8 | AU | 10 | Audit controls | (b) for logging, (g) for time sync | 3 and 8 |
| CSF Govern tag, CIS 8.1 only | govern |  |  |  |  |  |
| Software-update integrity note, NIST 5.2.0 only |  | SA |  |  |  |  |
| Manual organization reviews | the group named by the check | the family named by the check | 3, 11, or 12 | the standard named by the check | the Article 21 point named by the check | the annex section for that point |

DISA severity is not guessed. The Ubuntu 24.04 STIG V1R7 marks the telnet package as high, rule V-270647, so `telnet_absent` is CAT I with `category_source: stig`. Every other DISA file is `unassigned`, titled "Severity not taken from a STIG rule". CAT II and CAT III remain available for a later file that cites a medium or low rule.

Controls 3, 7, 9, 10, 11, 12, 13, 14, 15, 16, 17, and 18 of CIS have no file in this tree. PCI requirements 5, 6, and 9 have no file. NIST families with only a manual file are the organization reviews. Empty groups stay out of the score. A category filter that names one of them fails before the check, and the message lists the category ids that do have files.

A custom firewall rule is not a framework group. Its category id is `custom` and its title is `Custom rule`. The `rules` list in the config still decides which rules run. The `categories` block filters framework files only.

Article 21(j) of NIS2 has no annex section of its own in Regulation 2024/2690. The regulation places multi-factor authentication and secured communications in annex section 11, Access control. SSH login checks for the 2024 release are filed there.
