# pi-security

[English](README.md) | 한국어

pi-security는 [pi](https://github.com/earendil-works/pi) 코딩 에이전트에서 보안 점검을 진행하는 확장 기능입니다. `/security-review` 명령으로 점검을 요청하면, 지금 대화하는 에이전트가 사용자와 함께 점검 범위와 네트워크 접근 규칙을 정합니다. 그다음에는 별도의 planner가 점검을 이끕니다. planner는 짧은 라운드 단위로 동작하며, 라운드마다 점검 기록을 읽고 시작합니다. planner는 별도의 에이전트(worker)를 최대 32개까지 동시에 실행하여 보안 취약점(finding)을 찾고 검증합니다. 점검이 끝나면 pi-security가 근거와 재현 절차가 포함된 보고서를 작성합니다.

## 1. 요구 사항

| 항목 | 조건 |
|---|---|
| 운영체제 | macOS 또는 Linux |
| pi | 1.5 이상 |
| Node.js | 22.19 이상 |
| pi 확장 기능 | [pi-subagents](https://github.com/nicobailon/pi-subagents) 0.90 이상이 필요합니다. |
| 샌드박스 도구 | Linux에서는 `bubblewrap`, `socat`, `ripgrep`이 필요합니다. |
| 선택 기능 | worker가 웹 검색을 사용하려면 [pi-web-access](https://www.npmjs.com/package/pi-web-access)가 필요합니다. 바이너리를 분석하려면 IDA Pro 9.4 이상, [uv](https://github.com/astral-sh/uv), [ida-mcp](https://github.com/HexRaysSA/ida-mcp)가 필요합니다. |

## 2. 설치

```bash
pi install npm:pi-subagents

cd /path/to/pi-security
npm install
pi install /path/to/pi-security
```

`npm install`을 실행하면 확장 기능을 빌드하고, 실행에 필요한 다음 항목도 함께 설정합니다.

- 샌드박스 런타임에 패치를 적용합니다.
- worker가 사용하는 헤드리스 Chromium과 로그인에 사용하는 창이 있는 Chromium을 내려받습니다. `PI_SECURITY_SKIP_BROWSER=1`을 지정하면 이 단계를 건너뜁니다.
- Linux에서는 root 권한이 필요한 단계를 보여 주고, 사용자가 확인하면 sudo로 실행합니다. 대상은 apt-get으로 설치하는 샌드박스 도구(`bubblewrap`, `socat`, `ripgrep`), Ubuntu 24.04 이상에서 필요한 `scripts/setup-ubuntu-bwrap.sh`의 전용 bubblewrap, 브라우저가 사용하는 시스템 라이브러리입니다. 비밀번호는 sudo가 직접 입력받습니다.

터미널이 없는 환경(CI, 백그라운드 설치)이거나 `PI_SECURITY_SKIP_SUDO=1`을 지정했다면, root 단계를 실행하지 않고 실행할 명령만 출력합니다. `PI_SECURITY_AUTO_SUDO=1`을 지정하면 확인 절차 없이 실행합니다. 설정을 다시 실행하려면 `npm run setup`을 실행하고, 직접 실행하려면 다음 명령을 사용합니다.

```bash
sudo apt-get install bubblewrap socat ripgrep
sudo sh scripts/setup-ubuntu-bwrap.sh    # Ubuntu 24.04 이상
npm run setup-browser -- --login         # Linux에서 시스템 라이브러리도 설치하려면 --with-deps 추가
```

## 3. 빠른 시작

점검할 대상이 있는 디렉토리에서 pi를 실행하고, `/security-review` 뒤에 점검 요청을 작성합니다.

```text
/security-review 이 디렉토리의 소스 코드에서 인증과 접근 통제 보안 문제를 점검해 주세요. 실행 중인 서버는 없습니다.
```

```text
/security-review http://localhost:8080 에서 실행 중인 API를 점검해 주세요. 소스 코드는 이 디렉토리에 있습니다. 테스트 계정은 alice/alice123, bob/bob123입니다. DELETE 요청은 보내지 말고, localhost:9000 서비스는 점검 범위 밖입니다.
```

요청을 입력한 뒤에는 다음 순서로 진행됩니다.

1. **범위 확인:** 사용자의 세션이 점검 대상과 목표(goal)의 초안을 질문 화면으로 보여 줍니다. 내용이 맞으면 승인하고, 수정할 내용이 있으면 직접 입력합니다.
2. **점검 규칙 승인:** 제안된 네트워크 접근 규칙이 대화 상자에 표시됩니다. 사용자가 승인하기 전에는 어떤 네트워크 연결도 허용되지 않습니다.
3. **점검 진행:** planner와 worker들이 백그라운드에서 점검을 수행하며, 진행 상황은 화면 아래쪽의 상태 표시줄에 나타납니다. 그동안 사용자의 세션은 비어 있으므로, 진행 상황이나 결과를 언제든 물어볼 수 있고 방향을 바꾸라고 지시할 수도 있습니다. 세션은 그 지시를 기록하고, planner는 다음 라운드부터 그 지시를 따릅니다. planner가 사용자의 결정을 필요로 할 때에는(예: 목표를 포기할지, 네트워크 접근을 더 허용할지) 대화 상자가 표시됩니다.
4. **보고서 확인:** 모든 목표가 끝나면 `.pi-security/runs/<run 번호>/report.md`에 보고서가 작성됩니다.

**하나의 대상을 함께 사용하는 worker.** planner는 모든 intent에 어떤 작업과 함께 실행할 수 있는지(`target_use`)를 표시하고, pi-security는 그 표시에 따라 intent를 시작합니다. planner는 점검 기록을 근거로 이 값을 판단합니다. 대상이 하나뿐이고(VM 한 대, 시험 서버 한 대) 잘못 판단했을 때의 비용이 크다면, 얼마나 보수적으로 판단해야 하는지를 요청에 적어 주십시오.

| 값 | 의미 | 시작 조건 |
|---|---|---|
| `none` | 대상에 아무것도 보내지 않습니다(코드 검토, 바이너리 분석, 도구 작성). | 항상 시작합니다. |
| `shared` | 대상을 시험하되 상태를 시험 전과 같게 유지합니다. | 실행 중인 exclusive intent가 없을 때 시작합니다. |
| `exclusive` | 대상을 멈추거나, 충돌시키거나, 응답하지 못하게 하거나, 설정을 변경할 수 있습니다. 대상이 방해받지 않아야 결과에 의미가 있는 시험도 여기에 해당합니다. | 실행 중인 shared intent와 exclusive intent가 모두 없을 때 시작합니다. |

대기 중인 exclusive intent보다 뒤에 있는 shared intent도 함께 대기합니다. 그렇게 하지 않으면 exclusive intent가 계속 시작되지 못할 수 있기 때문입니다. 제어판과 웹 UI는 이런 intent에 "Exclusive" 또는 "Shared" 표지를 붙이고(대상을 사용하지 않는 intent에는 표지가 없습니다), 대기 중인 intent에는 어떤 intent를 기다리는지 표시합니다. 웹 UI의 Work 카드에서 exclusive intent에 포인터를 올리면, 그 intent가 대상을 단독으로 사용한 구간이 표시됩니다. 이 표시가 도입되기 전에 기록된 intent는 shared로 처리됩니다. 이 기능은 작업의 순서를 조정할 뿐이며 worker의 동작을 제한하지는 않습니다. `none`이나 `shared` intent의 worker는 대상을 방해하지 말라는 지시를 받지만, 지시를 어기더라도 차단되지 않습니다.

## 4. 명령과 단축키

| 명령 | 하는 일 |
|---|---|
| `/security-review <요청>` | 새 점검(run)을 시작합니다. 한 디렉토리에서는 한 번에 하나의 run만 진행할 수 있습니다. |
| `/security-review pause` | 진행 중인 run을 일시 정지합니다. |
| `/security-review pause in 4h30m` | 일시 정지를 예약합니다. 지정한 시간이 지나면 run이 자동으로 일시 정지됩니다. `pause at 18:30`은 시각을 지정하고, `pause cancel`은 예약을 취소합니다. 웹 UI에서는 슬라이더로 같은 예약을 설정합니다. |
| `/security-review resume [메시지]` | 일시 정지한 run이나, pi를 종료하여 멈춘 run을 이어서 진행합니다. 메시지는 planner에게 전달할 지시로 기록됩니다. |
| `/security-review stop` | run을 중지합니다. 그때까지의 결과를 보존할지 삭제할지 선택합니다. |
| `/security-review auto [on \| off]` | 진행 중인 run의 auto mode를 켜거나 끕니다. 진행 중인 run이 없으면 다음 run에 적용하고, 인자가 없으면 현재 상태를 알려 줍니다. 아래 설명을 참고하십시오. |
| `/security-review continue [메시지]` | 이미 끝난 run을 다시 열고 추가 지시를 전달합니다. 완료한 run에는 메시지가 필요합니다. |
| `/security-review report` | 완료한 run들의 finding을 모아서 `./security-review.md`를 작성합니다. |
| `/security-review runs` | 이 디렉토리에서 진행한 run 목록을 엽니다. 여기에서 run을 삭제할 수 있습니다. |
| `/security-review web [open \| stop]` | 점검 기록을 브라우저에서 볼 수 있는 웹 UI를 시작하거나, 열거나, 종료합니다. |

웹 UI는 접속 키 없이 사용합니다. 웹 UI는 모든 네트워크 인터페이스(`0.0.0.0`)에서 수신하므로, 이 컴퓨터나 다른 호스트에서 `http://<IP>:<포트>/`로 열 수 있습니다. 포트는 디렉토리마다 고정되며(47100~47899), 주소는 pi의 알림과 제어판 하단에 표시됩니다. IP 주소로만 접속할 수 있고 호스트 이름으로는 접속할 수 없습니다. run이 사용자에게 묻는 질문(범위, 점검 규칙, 결정, 로그인)은 pi뿐 아니라 웹 페이지의 창에도 표시되며, 어느 쪽에서든 먼저 한 답변이 반영됩니다. 포트에 접근할 수 있는 사람은 누구나 점검 기록을 읽을 수 있고 이 질문들에 답할 수 있습니다(규칙 승인 포함). 기록에는 토큰이나 계정 정보가 포함될 수 있으며 통신도 암호화되지 않습니다. 따라서 신뢰할 수 있는 네트워크에서만 사용하고, 필요하지 않을 때는 `/security-review web stop`으로 종료해야 합니다.

**auto mode**는 사용자가 자리를 비운 동안에도 run이 계속 진행되게 합니다. 설정에 `"autoMode": true`를 지정하거나 `/security-review auto on`을 입력한 경우에만 동작하며, 이 명령은 run이 진행되는 도중에도 사용할 수 있습니다. run의 범위와 첫 점검 규칙은 지금처럼 사용자가 직접 확정합니다. 그 뒤에는 다음과 같이 동작합니다.

- 질문(규칙 수정, planner가 묻는 결정, 이어 간 run의 추가 범위)은 pi와 웹 UI에서 30초 동안 사용자의 답을 기다립니다. 답이 없으면 판정 모델이 사용자를 대신해 답합니다. 판단 기준은 사용자가 쓴 내용, 즉 요청 원문과 확정한 범위, 이후에 준 지시입니다. 규칙 수정은 사용자가 분명히 적어 둔 제한을 넘지 않으면 승인하고, 목표는 기술적으로 도달할 수 없다는 근거가 기록에 있을 때만 철회합니다.
- 로그인 요청에 30초 동안 답이 없으면 지금은 로그인할 수 없는 것으로 처리합니다. 사용자가 질문에 답하거나 메시지를 입력하기 전까지는 로그인을 다시 묻지 않습니다.
- 모델 API 오류로 일시 정지된 run은 1, 2, 5, 10, 15분 간격으로 최대 6회까지 자동으로 재개합니다. 인증 키 거부나 잔액 소진은 재시도하지 않습니다. 재개를 기다리는 동안 `/security-review pause`를 입력하면, 사용자가 직접 재개할 때까지 일시 정지 상태가 유지됩니다.
- 자동으로 내린 결정은 사유와 함께 기록되고 run의 보고서에 정리됩니다. 판정 모델에는 고정된 금지 목록이 없으므로, 꼭 지켜야 하는 제한은 요청에 분명히 적어 주십시오(예: "staging.example.com만 점검하고 production은 건드리지 말 것"). 비용 상한도 없습니다.

`ctrl+\`를 누르면 제어판이 열립니다(설정 `panelShortcut`). 제어판에서는 계획, 작업, finding, 점검 규칙을 확인할 수 있고, 규칙을 하나씩 켜고 끌 수 있습니다.

## 5. 점검 규칙

점검 규칙은 run이 진행되는 동안 어떤 네트워크 접근을 허용할지 정합니다. 사용자가 요청에 제한 사항을 자연어로 적으면 사용자의 세션이 규칙으로 바꾸어 제안합니다. 제한 사항을 적을 때는 아래를 참고하면 좋습니다.

- **허용한 연결만 통과합니다.** 사용자의 세션과 worker가 실행하는 모든 셸 명령은 샌드박스 안에서 실행되고(planner는 셸을 사용하지 않습니다), 허용 규칙에 해당하지 않는 연결은 차단됩니다. 허용 규칙과 차단 규칙에 모두 해당하면 차단됩니다.
- **강제하는 제한과 강제하지 않는 제한이 있습니다.** 호스트, 포트, HTTP 메소드, 경로에 관한 제한은 샌드박스가 강제합니다. 요청 속도나 계정 잠금 금지 같은 요구 사항은 권고 사항(advisories)으로 분류하여, 에이전트에게 지시로만 전달됩니다.
- **메소드나 경로를 제한하면 run 전체에 제약이 생깁니다.** 요청 단위로 판정하려면 샌드박스가 HTTPS 통신을 복호화해야 합니다. 그래서 이런 규칙이 하나라도 있으면 모든 호스트에서 WebSocket, gRPC, 데이터베이스 클라이언트, Java HTTP 클라이언트를 사용할 수 없습니다.
- **프록시를 거치지 않는 프로그램은 연결할 수 없습니다.** HTTP 클라이언트, `ssh`·`scp`·`sftp`, `pisec-connect HOST PORT`만 규칙에 따라 연결됩니다. `nc`, `nmap` 같은 프로그램과 UDP, ICMP는 규칙과 관계없이 차단됩니다.
- **일부 기능은 샌드박스 밖에서 실행됩니다.** worker가 IDA에서 실행하는 IDAPython 코드, 웹 검색 도구, macOS에서 사용자가 직접 로그인하는 브라우저 창이 여기에 해당합니다. 브라우저와 IDA는 사용자가 해당 규칙(`browser.use`, `ida.use`)을 승인한 run에서만 사용됩니다.

## 6. 결과와 저장 파일

| 경로 | 내용 |
|---|---|
| `.pi-security/runs/<run 번호>/report.md` | run 하나의 보고서입니다. run이 끝나거나 중지되면 작성됩니다. |
| `./security-review.md` | `/security-review report`가 작성하는 통합 보고서입니다. 완료한 run만 포함하고, 중복된 finding은 하나로 합칩니다. |
| `.pi-security/security.db` | 모든 run의 기록입니다. 이후의 run이 이전 run에서 확인한 사실과 finding을 다시 활용합니다. |

범위에서 대상을 직접 테스트하도록 허용한 run에서는 PoC가 `.pi-security/runs/<run 번호>/intents/`에 저장된 finding만 `confirmed`로 기록합니다. PoC가 없으면 `likely`로 기록합니다.

`.pi-security/` 디렉토리에는 커밋을 방지하는 `.gitignore`가 자동으로 생성됩니다. 점검 기록과 보고서에는 토큰이나 계정 같은 값이 그대로 포함될 수 있으므로, 외부에 공유할 때 주의해 주십시오.

## 7. 설정

설정 파일은 `~/.pi/agent/pi-security.json`(모든 프로젝트), `<프로젝트>/.pi/pi-security.json`(pi가 신뢰하는 프로젝트), 환경 변수 `PI_SECURITY_CONFIG`로 지정한 파일의 순서로 읽으며, 나중에 읽은 값이 우선합니다. 모든 항목은 생략할 수 있습니다.

설정은 pi를 시작할 때와 run을 재개(resume)하거나 이어서 진행(continue)할 때 다시 읽습니다. 따라서 run을 일시 정지한 뒤 설정 파일을 고치고 재개하면 새 설정이 적용됩니다. 이후 시작하는 worker는 새 worker 설정을 사용하고, 다른 설정으로 실행되었던 일시 정지 중인 worker는 이어 가지 않고 새 worker가 기록된 내용을 읽고 이어서 진행합니다. `autoMode`, `sandbox`, `outputLanguage`는 run이 마지막으로 설정을 읽은 뒤 파일에서 값이 바뀐 경우에만 해당 run에 적용되므로, `/security-review auto on|off`로 run마다 바꾼 값은 그대로 유지됩니다. 파일에서 샌드박스를 켰는데 샌드박스를 시작할 수 없으면 run은 일시 정지 상태로 남습니다. `panelShortcut`과 `webPort`는 `/reload` 후에 적용됩니다.

| 항목 | 기본값 | 설명 |
|---|---|---|
| `workerModel` | pi-subagents 기본값 | worker가 사용할 모델입니다. |
| `plannerModel` | 지금 세션의 모델 | planner의 라운드가 사용할 모델이며, `"공급자/모델"` 형식으로 지정합니다. |
| `plannerThinking` | 지금 세션의 수준 | planner 라운드의 thinking 수준입니다(예: `"low"`). |
| `workerThinking` | pi-subagents 기본값 | worker의 thinking 수준입니다(예: `"low"`). |
| `reportModel` | 지금 세션의 모델 | 통합 보고서를 작성할 모델이며, `"공급자/모델"` 형식으로 지정합니다. |
| `maxWorkers` | `32` | 동시에 실행할 worker의 수(1~32)입니다. |
| `workerTimeoutMinutes` | `120` | worker 하나의 제한 시간(5~240분)입니다. 맡은 intent를 먼저 끝낸 worker는 그때 종료됩니다. 대상을 단독으로 사용하는 intent는 이 시간까지 대상을 점유할 수 있습니다. |
| `workerWrapUpMinutes` | `3` | worker의 제한 시간(`workerTimeoutMinutes`)이 끝나기 몇 분 전에 기록과 마무리를 지시할지 정합니다(0~30분, 제한 시간의 절반 이하). 이 시점부터 오래 걸리는 도구는 거부됩니다. `0`이면 끕니다. |
| `outputLanguage` | `"auto"` | 기록과 보고서를 작성할 언어입니다. `"auto"`는 요청에 사용한 언어를 따릅니다. |
| `autoMode` | `false` | `true`이면 새 run을 auto mode로 시작합니다(4절 참고). run마다 `/security-review auto on\|off`로 바꿀 수 있습니다. |
| `autoModeWaitSeconds` | `30` | auto mode에서 질문이 사용자의 답을 기다리는 시간(5~3600초)입니다. |
| `autoModeModel` | 지금 세션의 모델 | auto mode에서 사용자를 대신해 답하는 판정 모델이며, `"공급자/모델"` 형식으로 지정합니다. pi가 모르는 모델이면 세션의 모델이 대신 판정하고, auto mode가 시작될 때 그 사실을 알립니다. |
| `autoModeThinking` | `"medium"` | auto mode 판정 모델의 thinking 수준입니다(예: `"high"`). 모델이 지원하는 수준으로 맞춥니다. |

## 8. 문제 해결

- **"Sandbox unavailable" 경고가 나타납니다.** run을 시작할 때 샌드박스 테스트에 실패한 경우입니다. Linux라면 2절의 도구 설치와 Ubuntu 설정을 확인하십시오. 샌드박스 없이 진행하면 점검 규칙이 강제되지 않습니다.
- **"run #N is still active"라는 안내와 함께 새 run이 시작되지 않습니다.** 이전 run이 끝나지 않은 경우입니다. `/security-review resume`으로 이어서 진행하거나 `/security-review stop`으로 중지하십시오.
- **모델이 요청을 거부했다는 알림이 표시됩니다.** 모델이나 공급자의 안전 필터가 worker 하나의 요청을 거부한 경우입니다. 해당 intent만 실패로 처리되고 나머지 worker는 계속 진행하며, 다른 방법으로 확인할 수 있는지는 planner가 판단합니다. 이런 일이 자주 발생하면 보안 작업에 사용할 수 있는 모델을 `workerModel`에 지정한 뒤, run을 일시 정지했다가 재개하십시오.
- **worker의 접근이 계속 차단됩니다.** 제어판의 Constraints 탭에서 어떤 규칙이 차단했는지 확인하고, 필요한 접근이라면 사용자의 세션에 알려 주십시오. 세션이 새 규칙을 제안하고 사용자의 승인을 받습니다.
