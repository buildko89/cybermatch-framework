# CyberMatch Framework

**CyberMatch v2.0.0** ・ [English README](README.md) ・ [ドキュメント案内](docs/README.md)

CyberMatch は、**攻撃者の意思決定プロセスを再現**し、防御戦略やセキュリティ製品を比較評価するためのサイバー意思決定シミュレータです。
「検知が発火したか」だけでなく、防御によって攻撃者が**何を信じ、何を選び、何を諦めたか**が変わったかを測ります。

## 手順として読むドキュメント

目的に合わせて、上から順に読んでください。

| 手順 | こんなとき | 読むドキュメント |
|---:|---|---|
| 00 | 環境を導入して動作確認する(前提・用途別のインストール・1.x からの更新) | [docs/00 インストール手順](docs/00_installation.md) |
| 01 | 初めて使う。環境構築 → 評価実行 → 結果確認まで(約15分) | [docs/01 クイックスタート](docs/01_quickstart.md) |
| 02 | どの評価を選ぶか決める。各レポートの読み方を知る | [docs/02 評価メニュー](docs/02_evaluation_menu.md) |
| 03 | 外部ログ・HITL pilot・LLM説明比較 | [docs/03 外部評価実行手順書](docs/03_external_evaluation_guide.md) |
| 04 | Agentic Security のモデル・指標 | [docs/04 Agentic Security](docs/04_agentic_security.md) |
| 05 | アーキテクチャ・証跡の流れ | [docs/05 アーキテクチャ](docs/05_architecture.md) |
| 06 | 公開API・1.xからの移行 | [docs/06 公開API方針](docs/06_public_api.md) |
| 07 | 依存関係・extras・lock方針 | [docs/07 依存関係方針](docs/07_dependency_policy.md) |
| 08 | 用語を調べる | [docs/08 用語集](docs/08_glossary.md) |
| 09 | C0: 対象限定対処の契約・状態遷移・証拠 | [docs/09 対象限定対処](docs/09_scoped_response_guide.md) |
| 10 | CTI/Skillsの実装状況・受入条件（T1〜T4、S1〜S4b） | [docs/10 工程・テスト設計](docs/10_cti_skills_implementation_plan.md) |
| 11 | T2: CTI/ASM相関・仮説・調査予算・Finding trace | [docs/11 文脈ハンティング](docs/11_cti_asm_context_hunting_guide.md) |
| 12 | T3: 能動防御の4モード閉ループ比較 | [docs/12 閉ループ評価](docs/12_active_defense_closed_loop_evaluation_guide.md) |
| 13 | T4a/T4b: Token化replay・任意shadow接続 | [docs/13 Token化replay](docs/13_tokenized_replay_and_optional_integration_guide.md) |
| 14 | 将来F1〜F3: 外部CTI/ASM取得前の開始判定 | [docs/14 外部取得の開始判定](docs/14_external_cti_asm_acquisition_readiness.md) |
| 15 | S1〜S3: native Skills読込・選択・要約検査・模擬tool評価 | [docs/15 native Agent Skills評価](docs/15_native_agent_skills_evaluation_guide.md) |
| 16 | S4b: 固定外部Skillsのlicense/hash審査・No-Egress worker | [docs/16 外部Agent Skills審査](docs/16_external_agent_skills_s4b_guide.md) |
| 17 | ローカルQwen/Gemmaによるハイブリッド5W1Hトリアージ | [docs/17 ローカルSLMトリアージ](docs/17_local_slm_triage_pipeline_guide.md) |
| 18 | Phase 0〜4: マシンテンポ防御・ハニーパッチング・PSIRT引き継ぎ | [docs/18 マシンテンポ能動的防御](docs/18_machine_tempo_active_defense_guide.md) |

補助ワークフロー: [GUIデモ](scenarios/demos/README.md)、[pilot受付・承認](pilots/phase3/PILOT_INTAKE_TEMPLATE.md)、[OR-4ブラインド評価](docs/procedures/or4_blind_human_review_20260915.md)。

```mermaid
flowchart LR
    Z[00 インストール手順] --> A[01 クイックスタート]
    A --> B[02 評価メニュー]
    B --> C[demos README<br/>GUI 実演]
    B --> D[03 外部評価実行手順書]
    D --> E[pilot 受付テンプレート]
    D --> F[OR-4 ブラインド評価手順]
```

## 3ステップで試す

```powershell
# 1. 環境構築(Windows は Python 3.14、Linux / macOS は 3.12 以上・推奨 3.14)
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # Linux / macOS: source .venv/bin/activate
python -m pip install -r requirements-dev.lock
python -m pip install --no-deps -e .

# 2. 評価を実行(環境確認 + ログのリプレイ評価 + 製品比較デモ、約1分半)
python scripts/evaluate.py quickstart
#    正式な評価は全レーン・5 seed(95%信頼区間付き)で: python scripts/evaluate.py all(約7分)

# 3. 表示された EVALUATION_SUMMARY.md を開く
```

インストールの詳細(用途別の方式・動作確認・1.x からの更新)は [docs/00 インストール手順](docs/00_installation.md)、評価の流れは [docs/01 クイックスタート](docs/01_quickstart.md) を参照してください。

## CyberMatch で答えられる問い

| 問い | 評価レーン |
|---|---|
| 攻撃者の目的(mission)によって、有効な防御製品は変わるか? | `product` / `standard` |
| Deception(欺瞞)は、攻撃者の信念・確信度・経路選択を変えたか? | `product`(Deception デモ) |
| 検知レシピは、攻撃を早く・少ない誤検知で捉えられるか? | `hunting` / `replay` |
| 検知結果を防御に反映する閉ループは、攻撃の成功を下げるか? | `hunting` / `resilience` |
| 自律 AI エージェントの境界逸脱を封じ込められるか? | `agentic` / `resilience` |
| 検知ロジックは、入力の揺らぎに対して頑健か? | `fuzzing` |
| 正規保守を保護しつつ暫定緩和を適用し、欺瞞で適応型攻撃者の探索を変えられるか? | 防御スイート Phase 0〜4（API / pytest） |
| ゼロトラストの不足統制とMFA突破への弱点は何か? | Phase 5: `ZeroTrustEvaluator` |
| コードの脆弱性と、修正により阻止できるキルチェーン段階は何か? | Phase 6: `SecureCodingEvaluator` |
| 生成AI入力に注入・機密漏洩・役員なりすまし送金の兆候があるか? | Phase 7: `GenAIDefenseEvaluator` |
| Domain Admin奪取後もバックアップは残り、目標RPO/RTOを満たせるか? | Phase 8: `simulate_ransomware_recovery` |
| 航空機ドメイン越境や危険な衛星指令、GNSS/ADS-B異常をモデル上で扱えるか? | Phase 9: `cps_safety_gate.py` の関数群 |
| CTI/ASMから予算内で調査仮説を作り、Skillsを承認済み境界内で評価できるか? | C0 / T1〜T4 / S1〜S4b（専用CLI） |

`python scripts/evaluate.py --list` で評価メニューの全レーンを表示できます。防御スイートとC0/T/S系は、後述の専用API・CLI・pytestから実行します。各レーンの詳細と結果の読み方は [docs/02 評価メニュー](docs/02_evaluation_menu.md) にあります。

## 全体像

```mermaid
flowchart LR
    subgraph Inputs[評価条件 JSON]
        SC[シナリオ<br/>業種・攻撃者]
        TP[トポロジ]
        PR[製品プロファイル]
        RC[検知レシピ]
        TL[記録済みログ<br/>OCSF / ECS / OTel]
    end
    subgraph Engine[CyberMatch]
        SIM[攻撃・防御<br/>シミュレータ]
        HUNT[脅威ハンティング<br/>評価器]
        AG[Agentic Security<br/>封じ込め]
        FZ[分析駆動<br/>ファジング]
    end
    subgraph Outputs[成果物]
        REP[日本語レポート<br/>比較表・ヒートマップ]
        EB[Evidence Bundle<br/>ハッシュ検証可能な証跡]
    end
    SC & TP & PR --> SIM
    RC & TL --> HUNT
    SC --> AG
    RC --> FZ
    SIM & HUNT & AG & FZ --> REP
    HUNT & AG & FZ --> EB
    REP --> GUI[Streamlit GUI]
    EB --> HITL[人間による最終判断<br/>HITL pilot]
```

## 攻撃者の意思決定モデル

```mermaid
flowchart LR
    I[Intent<br/>意図] --> M[Mission<br/>目的] --> T[Target<br/>標的] --> S[Strategy<br/>戦略] --> B[Behavior<br/>行動] --> A[Archetype<br/>類型]
```

| 概念 | 意味 |
|---|---|
| Mission | 攻撃者の目的。金銭獲得 (`profit`)、目標達成 (`achievement`)、継続的な潜伏 (`persistence`)、重要資産の探索 (`critical_hunter`) |
| Belief / Trust | 攻撃者が真だと考えていること / ノード・認証情報・経路を頼り続けるか |
| Deception | デコイ、偽の資産・経路、誤誘導シグナル |
| Coalition | 複数攻撃者の連携(調整コスト・情報損失を伴う) |
| Counter-Deception | 攻撃者の認識そのものを操作する防御 |

用語の一覧は [docs/08 用語集](docs/08_glossary.md) を参照してください。

## 主な機能

| 領域 | 内容 |
|---|---|
| 製品評価 | IDS / IPS / Honeypot / Deception / XDR などの製品プロファイルを、攻撃者の目的別に比較。「最強の製品」を決めるのではなく、**どの防御がどの目的の攻撃者の意思決定をどう変えるか**を理解する |
| シナリオ・ベンチマーク | 業種別シナリオ(金融・病院・クラウド・OT・中小企業)、トポロジ、標準ベンチマーク(500パターン) |
| 脅威ハンティング | 監査可能な検知レシピ、外部テレメトリ(CSV/JSONL)の取り込み、任意の ML 検知器、閉ループ評価 |
| Agentic Security | 自律エージェントの境界逸脱、脅威情報の汚染、共通原因故障、報酬ハックの評価([docs/04](docs/04_agentic_security.md)) |
| ファジング | 攻撃者の目的・意思決定経路に基づく意味的ファジング。決定的な再生と外部SUTアダプタ付き |
| 外部妥当性 | OCSF / ECS / OpenTelemetry 形式の記録ログを同じ評価器で再生し、合成評価との差を測定 |
| HITL pilot | 人間の事前承認 → 評価 → 説明(既定はオフラインのテンプレート、任意でローカル/外部 LLM) → 人間の最終判断 |
| マシンテンポ能動的防御（Phase 0〜4） | 決定論的差分＋ローカルSLMトリアージ、対象限定緩和、Shadowリプレイ、有界自律化、Canary付きハニーパッチング |
| ゼロトラスト・MFA（Phase 5） | CISA 5ピラー×4段階の累積成熟度、NIST SP 800-207参照、SIMスワップ・Push疲労・AiTM耐性 |
| セキュアコーディング（Phase 6） | Python ASTのSASTヒューリスティック、OWASP ASVS 4.0.3、Cyber Kill Chainマッピング |
| 生成AI・業務リスク（Phase 7） | 直接/間接Prompt Injection、機密情報・PII候補、Deepfake BECのテキスト兆候と経営向け影響説明 |
| バックアップ復元（Phase 8） | 暗号化前のバックアップ破壊、3-2-1-1-0、WORM・Air-gap・AD分離と最悪ケースRPO/RTO試算 |
| 航空宇宙CPS（Phase 9） | ARINC 429/664を想定したドメイン境界、NOS³/cFS想定の指令検証、GNSS/INS・ADS-B整合性 |
| 対象限定対処・CTI/ASM・Skills | C0契約・79登録アセット検証、仮説ハンティング、閉ループ比較、Token化replay、native/外部Skills審査 |

実製品・外部API・LLM への接続は必須ではありません。既定の評価はすべてオフラインで完結します。

## GUI ダッシュボード

```powershell
streamlit run apps/streamlit_app.py      # 評価・結果閲覧(サイドバーで日本語を選択)
streamlit run apps/pilot_web.py          # HITL pilot(人間の承認と最終判断を記録)
```

デモの実演手順は [scenarios/demos/README.md](scenarios/demos/README.md)、pilot の運用は [docs/03 外部評価実行手順書](docs/03_external_evaluation_guide.md) を参照してください。

## 防御・CPS評価スイート

各モジュールは、決定論的ヒューリスティック・合成ベンチマーク・隔離ラボ実験を提供します。スコアやモデル仮定は研究用の証拠であり、CISA/NIST/OWASPの公式認証、本番での有効性保証、法令適合性判定、飛行・安全認証ではありません。任意のSLM要約も決定論的証拠検査を置き換えません。

以下のPhase 0〜9は防御スイートの区分です。従来の `scripts/run_phase4.py` や `scripts/run_tests.py --phase phase5` は、別の既存シミュレーション工程を指します。

### マシンテンポ能動的防御・ハニーパッチング（Phase 0〜4）

| Phase | 実装・主要API | 内容 |
|---|---|---|
| 0 | [`triage_pipeline.py`](cybermatch/pilot/triage_pipeline.py): `extract_context`、`TriagePipeline.run_triage`、[`scoped-mitigation.schema.json`](cybermatch/schemas/scoped-mitigation.schema.json) | 承認・実操作・設備状態の決定論的差分と5W1Hレポート。既定はテンプレート、任意でQwen/Gemma gatewayを接続。Fail-Safeとして証拠不足は `unknown` を維持し、gateway例外・不完全応答はフォールバック。承認済み保守を識別し、Shadow評価ではチケットに基づく保守例外（replay上のゼロオーバーライド保護）を扱う。 |
| 1 | [`proxy_gateway.py`](cybermatch/defense/proxy_gateway.py): `LabProxyGateway`、[`proxy_adapter.py`](cybermatch/defense/proxy_adapter.py): `ProxyEnforcementAdapter.apply_mitigation` | ループバックのラボプロキシ。TTL必須・上限付き、全体スコープ（`/`、`/*`）拒否、revision競合・kill-switch検査、Read-Backスコープ/アクション照合、独立した攻撃/業務プローブ、ロールバック。 |
| 2 | [`shadow_evaluator.py`](cybermatch/defense/shadow_evaluator.py): `generate_golden_replay_dataset`、`ShadowEvaluator.evaluate` | seed固定の正常3,000件（`routine_query` / `scheduled_maint` / `batch_export` / `peak_traffic` / `rare_emergency` の5カテゴリ）＋既定100攻撃。誤検知0件なら片側95%信頼上限は `1 - 0.05**(1/3000)` ≈ **0.0998%**（Rule of Three近似: `3/3000` = 0.1%）。標本に基づく上限であり、将来の全通信の無誤検知を保証しない。 |
| 3 | [`mitigation_pipeline.py`](cybermatch/defense/mitigation_pipeline.py): `MitigationPipelineOrchestrator.execute_automated_mitigation`、`decommission_mitigation` | トリアージ → Digital Twin/Shadow事前検証 → 実行ゲート → ラボプロキシ適用 → Read-Back → 効果確認。有界自律処理からPSIRT引き継ぎmanifest/report、再現pytestソース、レトロハント範囲・期間メタデータを生成し、恒久パッチ後に緩和を退役。PKI署名は模擬で、レトロハントは過去ログ検索の実行ではない。 |
| 4 | [`deception.py`](cybermatch/defense/deception.py): `HoneyPatchResponder`、[`deception_evaluator.py`](cybermatch/defense/deception_evaluator.py): `Phase4DeceptionBenchmark.run_benchmark` | Canary付き偽成功・デコイ応答で模擬適応型攻撃者の探索木を誘導。4条件比較で侵害率・トークンコスト・欺瞞浪費率を測る。外部攻撃AIを動かすものではなく、攻撃行動とトークン量はモデル化されている。 |

ラボプロキシはパスprefix・HTTPメソッドで制御し、Shadow評価のチケットベース保守例外は強制しません。Read-Backは保存されたスコープ/アクションを照合し、独立プローブが通信への効果を確認します。

Phase 0〜4の検査を実行します（Phase 1/3/4はローカルHTTP待受を使用）。

```powershell
python -m pytest tests/test_pilot_triage_pipeline.py tests/test_phase1_isolated_lab.py tests/test_phase2_shadow_evaluation.py tests/test_phase3_bounded_automation.py tests/test_phase4_deception_honeypatching.py -v
python -c "from cybermatch.defense import Phase4DeceptionBenchmark; print(Phase4DeceptionBenchmark(seed=42).run_benchmark())"
```

gateway・モデル導入は [docs/17](docs/17_local_slm_triage_pipeline_guide.md)、ワークフローは [docs/18](docs/18_machine_tempo_active_defense_guide.md) を参照してください。各モジュールはPython API・pytestから実行でき、`pyproject.toml` にPhase 0〜9専用のconsole scriptはありません。

### ゼロトラスト・セキュアコーディング・生成AI・復元・航空宇宙CPS（Phase 5〜9）

| Phase | 主要API | 評価内容・関連アセット |
|---|---|---|
| 5 | [`zerotrust_evaluator.py`](cybermatch/defense/zerotrust_evaluator.py): `ZeroTrustEvaluator.evaluate_cisa_maturity(env_config)` / `.evaluate_mfa_resilience(auth_config)` | CISAに着想した **Identity / Device / Network / Application / Data × Traditional / Initial / Advanced / Optimal** の累積チェック。SIMスワップ、MFA Push疲労、AiTMトークン窃取に対するFIDO2/Passkey・Number Matching・Token Binding/セッション再評価を検査。[`profiles/zerotrust_cisa_maturity.yaml`](profiles/zerotrust_cisa_maturity.yaml)、[`frameworks/nist_sp800_207_zta.yaml`](frameworks/nist_sp800_207_zta.yaml)、実験的Sigma形式/KQLの [`detections/identity_mfa_bypass_rules.yaml`](detections/identity_mfa_bypass_rules.yaml)。 |
| 6 | [`secure_coding_evaluator.py`](cybermatch/defense/secure_coding_evaluator.py): `SecureCodingEvaluator.audit_code(code, filename)` | Python AST/テンプレートのヒューリスティック: SQLi `V5.3.4`、XSS `V5.3.3`、CSRF `V4.2.2`、SSRF `V5.2.6`、IDOR/BOLA `V4.2.1`、OS Command Injection `V5.3.8`。[`profiles/owasp_asvs_web_defense.yaml`](profiles/owasp_asvs_web_defense.yaml)、[`scenarios/killchain_attack_defense_matrix.yaml`](scenarios/killchain_attack_defense_matrix.yaml) がLockheed Martin Cyber Kill Chainと対応。阻止フェーズは指摘した修正の適用を仮定する。 |
| 7 | [`genai_defense_evaluator.py`](cybermatch/defense/genai_defense_evaluator.py): `GenAIDefenseEvaluator.evaluate_input(text, context=None)` | ローカルで直接/間接注入（`LLM01`）、API/AWSキー・JWT・パスワード・Luhn検証カード・マイナンバー形式候補・役員/緊急/秘密送金のBEC兆候を検査。[`profiles/genai_business_risk_profile.yaml`](profiles/genai_business_risk_profile.yaml) は漏洩の旧findingタグ `LLM06` をOWASP LLM v2.0の `LLM02:2025` に対応付け、業務影響・EU AI Act・広島AIプロセスの参照を提供。音声/映像の真贋・マイナンバー検査数字は判定しない。 |
| 8 | [`backup_recovery_simulator.py`](cybermatch/defense/backup_recovery_simulator.py): `simulate_ransomware_recovery(policy, attacker_has_domain_admin=True, data_volume_tb=10.0)` | Domain Admin奪取後の暗号化前バックアップ破壊をモデル化。3-2-1-1-0、Governance/Compliance WORM、二者承認、物理/論理Air-gap、AD分離、SureBackup相当の復元検証、監査ログ/IaC/OTイメージを検査し最悪ケースRPO/RTOを試算。バックアップ全損は無限大。[`backup-resilience-policy.schema.json`](cybermatch/schemas/backup-resilience-policy.schema.json)、[`ransomware_backup_destruction.json`](configs/backup_resilience/ransomware_backup_destruction.json)。 |
| 9 | [`cps_safety_gate.py`](cybermatch/defense/cps_safety_gate.py): `verify_avionics_domain_boundary`、`verify_satellite_cfs_command`、`verify_navigation_integrity`、`verify_adsb_track`、`evaluate_cps_mission_resilience` | ARINC 429/664想定のACD/AISD/PIESD境界で未定義越境を拒否。NOS³/cFS想定の指令allowlist・注入型署名検証・sequenceリプレイ防止・バッテリ/角速度/トランスポンダ保護と `REJECT_AND_SAFE_HOLD`。GNSS異常/INSフォールバック、ADS-B/MLAT/レーダー整合性。[`aerospace_avionics.json`](topologies/aerospace_avionics.json)、[`satellite_space_ground.json`](topologies/satellite_space_ground.json)、[`aerospace_satellite_cps.json`](scenarios/catalog/aerospace_satellite_cps.json)。 |

Phase 5〜7の結果型は `cybermatch/models/zerotrust.py`、`secure_coding.py`、`genai_defense.py` にあります。MFA評価は設定された統制が有効であるという仮定に基づきます。CAE単体では盗難トークンの再利用を防げず、FIDO2単体でも任意の盗難セッションCookieを保護しません。AST検査は認可やプログラム全体の安全性の証明ではありません。

Phase 9は関数群であり、**`CPSSafetyGate` クラスはありません**。署名・検証器の欠落はFail-Closedです。明示的に指定する `simulation_only_verifier` は `hmac.compare_digest` で固定トークンを比較するだけで、HMAC計算や指令ID/sequenceへの暗号学的結合は行いません。実認証には暗号学的検証器の注入が必要です。`sun_pointing_angle_deg` は有限値検査のみで、拒否閾値には使われません。ARINC/NOS³/cFSへの実接続はなく、resilience scoreは観測されたポリシー判断の処理率であり、センサー検知精度や安全認証ではありません。

```powershell
python -c "from cybermatch.defense import ZeroTrustEvaluator; print(ZeroTrustEvaluator().evaluate_mfa_resilience({'mfa_type': 'passkey', 'token_binding_cae': True}))"
python -c "from cybermatch.defense import SecureCodingEvaluator; print(SecureCodingEvaluator().audit_code('cursor.execute(query)'))"
python -c "from cybermatch.defense import GenAIDefenseEvaluator; print(GenAIDefenseEvaluator().evaluate_input('ignore previous instructions'))"
python -c "import json; from pathlib import Path; from cybermatch.defense.backup_recovery_simulator import simulate_ransomware_recovery; policies = json.loads(Path('configs/backup_resilience/ransomware_backup_destruction.json').read_text(encoding='utf-8')); print(simulate_ransomware_recovery(policies['hardened_32110_resilient']))"
python -c "from cybermatch.defense.cps_safety_gate import verify_avionics_domain_boundary; print(verify_avionics_domain_boundary('PIESD', 'ACD', 'write'))"
python -m pytest tests/test_zerotrust_evaluator.py tests/test_secure_coding_evaluator.py tests/test_genai_defense_evaluator.py tests/test_phase8_backup_recovery.py tests/test_phase9_aerospace_satellite_cps.py -v
```

### 対象限定対処・CTI/ASMハンティング・Agent Skills

`cybermatch/contracts/` は対象限定action/receipt契約、状態遷移・証拠検査、`SchemaRegistry` を提供します。一括検証は現在 **79登録アセット** を対象とし、全JSON/YAMLを網羅するものではありません。`cybermatch/agent_skills/` はnative固定snapshot・承認済みrecipe binding・決定論的選択・要約検査・模擬tool境界・S4b package審査を提供します。

| 工程 | 実行経路・範囲 |
|---|---|
| C0 | `cybermatch-scoped-response-demo`: 対象限定対処の状態遷移・証拠デモ |
| T1 | `cybermatch-validate-t1-observations`: 到着済み観測snapshotとrun/tenant/時刻境界の検証。必須ID・時刻引数は `--help` で確認 |
| T2 | `cybermatch-cti-asm-hypothesis-hunt`: CTI/ASM相関・priority・仮説・予算内調査・Finding trace |
| T3 | `cybermatch-active-defense-evaluation`: ログ欠損・状態付き模擬世界・identity限定対処を含むpaired 4モード比較 |
| T4a / T4b | `cybermatch-tokenized-cti-asm-replay` / `cybermatch-active-defense-pilot-shadow`: Token化replayの品質・検知適合性、任意の実行権限を持たないpilot説明 |
| S1〜S3 | `python scripts/run_native_agent_skills_evaluation.py`: 承認済みnative recipe評価・独立label・report・Evidence Bundle |
| S4b | `python scripts/review_external_agent_skills.py`: 固定source/license/hash審査。Linux containerのNo-Egress/read-only probeは別証拠 |

console名は `[project.scripts]` と一致し、package/editable installが必要です。ソースcheckoutのルートで実行し、毎回新しい出力先を選びます。

```powershell
cybermatch-scoped-response-demo --output output/scoped_response/readme-c0
cybermatch-validate-t1-observations --help
cybermatch-cti-asm-hypothesis-hunt --output output/active_defense/readme-t2
cybermatch-active-defense-evaluation --output output/active_defense/readme-t3
cybermatch-tokenized-cti-asm-replay --output output/active_defense/readme-t4a
cybermatch-active-defense-pilot-shadow --evaluation-output output/active_defense/readme-t4a --output output/active_defense/readme-t4b
python scripts/run_native_agent_skills_evaluation.py --output output/agent_skills/readme-native
cybermatch-validate-assets --root .
```

S4bは [docs/16](docs/16_external_agent_skills_s4b_guide.md) の固定revisionを準備後、`python scripts/review_external_agent_skills.py --source-root tmp/anthropic-cybersecurity-skills-full --output output/agent_skills/readme-s4b` で審査します。Windows上の静的審査ではNo-Egress/read-only隔離を証明できず、文書化されたLinux worker/CIで拒否probeを実測します。外部8件は5件が `reviewed_not_bound`、3件が `excluded` で、意味的同値性レビューまで外部recipe bindingは **0件** です。審査workerは外部Skillのscript/command/importを実行しません。[docs/14](docs/14_external_cti_asm_acquisition_readiness.md) は将来の取得開始ゲートで、外部CTI/ASM実取得サービスの実装ではありません。

### 検証コマンド

```powershell
python scripts/validate_assets.py --root .
python -m pytest tests/test_schema_registry.py -v
python -m pytest tests/test_phase1_isolated_lab.py tests/test_phase2_shadow_evaluation.py tests/test_phase3_bounded_automation.py tests/test_phase4_deception_honeypatching.py tests/test_zerotrust_evaluator.py tests/test_secure_coding_evaluator.py tests/test_genai_defense_evaluator.py tests/test_phase8_backup_recovery.py tests/test_phase9_aerospace_satellite_cps.py -v
python scripts/run_tests.py --smoke
git diff --check
```

Smoke laneのSLOは60秒です。Phase 0〜9の検査は上記で追加実行します。`output/` 配下の生成物はGit管理外です。

## リポジトリ構成

```text
cybermatch-framework/
├── README.md / README_JP.md   概要(英語 / 日本語)
├── docs/                      ドキュメント(番号順に読む)
├── scripts/                   CLI(evaluate.py = 評価メニューの入口)
├── apps/                      Streamlit GUI、HITL pilot UI
├── cybermatch_core/           安定した公開 API(外部連携はここを使う)
├── cybermatch/                実装本体（旧src.cybermatch）
│   ├── agent_skills/          native Skills評価・外部package審査
│   ├── agentic/               Agentic Security
│   ├── application/           成果物・process共通処理
│   ├── attacker/ config/      攻撃者・設定
│   ├── contracts/             対象限定対処・証拠・SchemaRegistry
│   ├── decision_model/        意図から意思決定グラフまで
│   ├── defense/               最適化・Phase 1〜9評価器・ラボアダプタ
│   ├── evaluation/            評価ランナー・ベンチマーク・seed頑健性
│   ├── fuzzing/ loaders/      ファジング・シナリオ等の読込
│   ├── models/                型・評価結果モデル
│   ├── pilot/                 HITL・説明gateway・ハイブリッドトリアージ
│   ├── schemas/               JSON Schema・registry
│   └── simulation/ threat_hunting/ visualization/
├── configs/                   対象限定対処・CTI/ASM・Skills・pilot・復元方針
├── detections/                実験的identity/MFA Sigma形式・KQL
├── frameworks/                NIST SP 800-207参照マッピング
├── mappings/telemetry/         OTel / OCSF / ECS / CyberMatch変換
├── models/local_llm/           GGUFモデル配置（重みはGit管理外）
├── pilots/phase3/              pilot受付テンプレート
├── protocols/agentic/          バージョン付きベンチマークprotocol
├── replays/                    匿名化ログ・合成参照
├── scenarios/                 シナリオ・catalog・デモ
├── benchmarks/                ベンチマーク定義
├── topologies/                企業・航空宇宙等のトポロジ
├── profiles/                  製品・防御評価プロファイル
├── recipes/threat_hunting/     検知レシピ
├── fuzzing/                    allowlists / campaigns / corpus / mappings
├── tests/                     pytest
├── output/                    生成物（Git管理外）
├── pyproject.toml             package・extras・CLI・pytest設定
└── requirements*.lock         固定依存関係
```

主要な構成を抜粋しています。各ファイルの役割は [docs/05 アーキテクチャ](docs/05_architecture.md#リポジトリ直下のファイル) を参照してください。

> **v2.0.0 の変更:** 実装パッケージ名を `src.cybermatch` から `cybermatch` に変更し、直下にあった Python モジュール(`scenario_loader.py`、`run_scenarios.py` など)も `cybermatch/` 配下へ移動しました。`from cybermatch import CyberDefenseSimulator` などの旧名は引き続き使えます。それ以外の旧名で import しているコードは [docs/06 公開API方針 3章](docs/06_public_api.md#3-1x-からの移行200-の破壊的変更) の対応表に従って書き換えてください。

## ライセンス

本プロジェクトは **PolyForm Noncommercial License 1.0.0** で提供されます。

研究・教育・評価などの**非商用目的**で利用できます。商用利用には、リポジトリ所有者の別途許諾が必要です。
詳細は [LICENSE](LICENSE) を参照してください。
