(function () {
  "use strict";

  const MAX_LOG_LENGTH = 200000;
  const MAX_RESULTS = 3;
  const MAX_EVIDENCE_LINES = 4;

  const DIAGNOSTIC_RULES = [
    {
      id: "dns-resolution",
      category: "ネットワーク / DNS",
      title: "接続先の名前をIPアドレスへ変換できていない可能性",
      codes: ["0x80072ee7", "11001", "wsahost_not_found", "err_name_not_resolved"],
      keywords: ["名前解決", "name resolution", "could not resolve host", "no such host", "dns", "サーバーが見つかりません"],
      exclude: ["dns cache successfully flushed"],
      context: ["接続", "共有フォルダ", "web", "サイト", "vpn"],
      cause: "PCが接続先の名前から正しいIPアドレスを調べられていません。ネットワーク未接続、DNS設定、VPN、接続先名の入力間違いなどが考えられます。",
      checks: ["Wi-Fiまたは有線LANが接続済みか確認する", "ほかの社内サイトや共有フォルダを開けるか確認する", "接続先名の綴りやURLを確認する", "VPNが必要な環境ではVPNの接続状態を確認する"],
      actions: ["ネットワークを一度切断して再接続する", "接続先名をコピーし直して再試行する", "同じ症状が複数人に出ている場合は時間と接続先名をIT担当へ伝える"],
      escalate: "ほかの端末では接続できるのに自分の端末だけ失敗する場合、または社内全体で名前解決に失敗している場合",
      caution: "DNS設定やIPアドレスを自己判断で変更しないでください。"
    },
    {
      id: "network-timeout",
      category: "ネットワーク / タイムアウト",
      title: "接続先から時間内に応答がなかった可能性",
      codes: ["0x80072ee2", "10060", "etimedout", "err_connection_timed_out"],
      keywords: ["timed out", "timeout", "time-out", "タイムアウト", "応答がありません", "応答時間が長すぎ"],
      exclude: ["timeout value", "timeout setting"],
      context: ["接続", "サーバー", "ネットワーク", "vpn", "データベース"],
      cause: "通信経路が不安定、接続先が停止中、VPN未接続、または接続先が混雑している可能性があります。",
      checks: ["ほかのWebサイトや社内システムが使えるか確認する", "数分待って同じ操作を1回だけ再試行する", "VPNやネットワークの接続状態を確認する", "周囲の人にも同じ症状が出ているか確認する"],
      actions: ["作業内容を保存してからネットワークを再接続する", "発生時刻と接続先、何回発生したかを記録する"],
      escalate: "10分以上続く場合、複数人で発生している場合、または重要な業務が止まっている場合",
      caution: "同じ送信操作を繰り返すと、二重登録になる業務システムがあります。再試行は慎重に行ってください。"
    },
    {
      id: "connection-refused",
      category: "ネットワーク / 接続拒否",
      title: "接続先は見えているが、サービスが接続を受け付けていない可能性",
      codes: ["10061", "econnrefused", "err_connection_refused", "sqlstate 08001"],
      keywords: ["connection refused", "接続が拒否", "actively refused", "対象のコンピューターによって拒否", "接続を開けませんでした"],
      exclude: [],
      context: ["サーバー", "service", "サービス", "データベース", "ポート"],
      cause: "接続先PCには到達していますが、対象サービスが停止している、接続先やポートが違う、または通信が制限されている可能性があります。",
      checks: ["接続先の名前やURLが正しいか確認する", "周囲の人が同じシステムへ接続できるか確認する", "メンテナンスのお知らせが出ていないか確認する"],
      actions: ["発生時刻、接続先、操作内容を控える", "サービスの管理権限がない場合はIT担当へ連絡する"],
      escalate: "再試行しても失敗する場合、または複数人で発生している場合",
      caution: "ファイアウォールの無効化やポート開放は行わないでください。"
    },
    {
      id: "account-lockout",
      category: "認証 / アカウント",
      title: "アカウントがロックされている可能性",
      codes: ["0xc0000234", "1909", "event id 4740", "イベント id: 4740", "イベントid 4740"],
      keywords: ["account locked", "account is locked", "アカウントがロック", "ロックアウト", "too many failed", "サインイン試行回数"],
      exclude: [],
      context: ["ログイン", "サインイン", "パスワード", "認証"],
      cause: "パスワードの連続間違い、または古いパスワードを保存した別の端末やアプリが繰り返し接続したため、アカウントが一時的にロックされた可能性があります。",
      checks: ["Caps Lockや日本語入力が有効になっていないか確認する", "スマートフォン、別PC、メールソフトなどに古いパスワードが残っていないか確認する", "パスワード変更直後か確認する"],
      actions: ["追加のログイン試行を止める", "社内の解除手順がある場合はそれに従う", "解除後、保存済みの古いパスワードを更新する"],
      escalate: "待機しても解除されない場合、心当たりのないログイン試行がある場合、または至急利用する必要がある場合",
      caution: "パスワードや認証コードを診断結果や問い合わせ文に記載しないでください。"
    },
    {
      id: "access-denied",
      category: "認証 / アクセス権限",
      title: "必要なアクセス権限がない可能性",
      codes: ["0x80070005", "0xc0000022", "error 5", "win32exception (5)"],
      keywords: ["access is denied", "access denied", "アクセスが拒否", "アクセス拒否", "permission denied", "権限がありません", "unauthorizedaccess"],
      exclude: ["access denied list", "アクセス拒否一覧"],
      context: ["フォルダ", "ファイル", "共有", "アプリ", "実行"],
      cause: "現在のユーザーに、対象のファイル、フォルダ、共有先、または操作を行う権限が付与されていない可能性があります。",
      checks: ["正しいWindowsアカウントでサインインしているか確認する", "以前は同じ場所を開けていたか確認する", "同じ部署・役割の人が対象を開けるか確認する", "対象のパスやファイル名を確認する"],
      actions: ["必要な対象と業務上の理由を整理して権限申請する", "一時的な不具合の可能性がある場合はサインアウト前に作業を保存する"],
      escalate: "業務上必要な場所へアクセスできない場合、または以前は使えていたのに突然拒否された場合",
      caution: "管理者として実行したり、他人のアカウントを借りたりして回避しないでください。"
    },
    {
      id: "network-share",
      category: "共有フォルダ",
      title: "共有フォルダまたは接続先PCへ到達できない可能性",
      codes: ["0x80070035", "system error 53", "システム エラー 53", "error_bad_netpath"],
      keywords: ["network path was not found", "ネットワーク パスが見つかりません", "ネットワークパスが見つかりません", "unc path", "共有フォルダ", "\\\\"],
      exclude: ["共有フォルダを作成しました"],
      context: ["開けない", "接続", "アクセス", "エクスプローラー"],
      cause: "共有先のPCやサーバーが停止している、ネットワークやVPNに未接続、共有名が変更された、またはパスが間違っている可能性があります。",
      checks: ["共有フォルダのパスをコピーし直す", "社内ネットワークまたはVPNへ接続しているか確認する", "同じ共有先をほかの人が開けるか確認する", "接続先PCの電源が必要な運用か確認する"],
      actions: ["エクスプローラーを閉じてから一度だけ開き直す", "正しい共有先を社内資料や担当者に確認する"],
      escalate: "正しいネットワークとパスでも開けない場合、または複数人で開けない場合",
      caution: "共有先の設定や資格情報を自己判断で削除しないでください。"
    },
    {
      id: "file-in-use",
      category: "ファイル / 使用中",
      title: "対象ファイルが別のアプリまたは利用者によって使用中の可能性",
      codes: ["0x80070020", "error_sharing_violation", "winerror 32"],
      keywords: ["being used by another process", "別のプロセスで使用", "使用中です", "sharing violation", "他のユーザーによってロック", "編集のためロック"],
      exclude: [],
      context: ["ファイル", "excel", "word", "保存", "削除"],
      cause: "同じファイルを別のアプリや利用者が開いているか、アプリが終了後もファイルをつかんだままになっている可能性があります。",
      checks: ["同じファイルを開いているアプリがないか確認する", "共有ファイルの場合はほかの利用者が編集中でないか確認する", "プレビュー画面で対象ファイルを表示していないか確認する"],
      actions: ["開いているアプリを通常の手順で閉じてから再試行する", "急ぎの場合は別名で保存し、元ファイルを上書きしない"],
      escalate: "誰も開いていないのに長時間解除されない場合、または共有ファイルの所有者が不明な場合",
      caution: "ロックファイルを無理に削除すると、編集中の内容が失われることがあります。"
    },
    {
      id: "disk-full",
      category: "ディスク / 容量",
      title: "保存先の空き容量が不足している可能性",
      codes: ["0x80070070", "error_disk_full", "enospc", "112"],
      keywords: ["disk full", "no space left", "空き領域がありません", "ディスクに十分な空き領域がありません", "容量不足", "空き容量が不足"],
      exclude: ["空き容量を確認しました"],
      context: ["保存", "更新", "インストール", "コピー", "c:"],
      cause: "PC本体、共有先、または一時保存領域の空き容量が不足し、保存や更新を続けられない可能性があります。",
      checks: ["エクスプローラーの「PC」で対象ドライブの空き容量を確認する", "保存先がPC本体か共有フォルダか確認する", "ごみ箱やダウンロードフォルダに不要な大容量ファイルがないか確認する"],
      actions: ["社内ルールで削除してよい不要ファイルだけを整理する", "別の承認済み保存先がある場合はそちらへ保存する", "Windows Updateの場合は作業を保存してからIT担当へ相談する"],
      escalate: "何を削除してよいか判断できない場合、共有先が満杯の場合、または空き容量があるのに同じエラーが出る場合",
      caution: "Windowsフォルダや用途不明のファイルは削除しないでください。"
    },
    {
      id: "print-spooler",
      category: "プリンター",
      title: "印刷を管理するサービスが停止または応答していない可能性",
      codes: ["0x000006ba", "1722", "event id 7031", "イベント id: 7031"],
      keywords: ["print spooler", "spooler service", "印刷スプーラー", "スプーラー サービス", "スプーラーサービス", "printer spooler"],
      exclude: ["print spooler started successfully", "印刷スプーラーを開始しました"],
      context: ["印刷", "プリンター", "print", "printer"],
      cause: "印刷データを順番に処理するWindowsサービスが停止したか、印刷待ちデータで動けなくなっている可能性があります。",
      checks: ["ほかのアプリから印刷できるか確認する", "同じプリンターをほかの人が使えるか確認する", "プリンター本体に紙詰まりやエラー表示がないか確認する", "印刷待ち一覧に停止した文書がないか確認する"],
      actions: ["アプリを閉じずに、まず作業中の文書を保存する", "プリンター本体の案内に従って紙やトナーを確認する", "サービス操作の権限がない場合はIT担当へ連絡する"],
      escalate: "複数のアプリで印刷できない場合、印刷待ちを取り消せない場合、または複数人で発生している場合",
      caution: "業務中の他人の印刷ジョブを許可なく削除しないでください。"
    },
    {
      id: "windows-update",
      category: "Windows Update",
      title: "Windows Updateの取得または適用に失敗した可能性",
      codes: ["0x80070002", "0x8007000d", "0x8024402c", "0x80240034", "0x800f081f"],
      keywords: ["windows update", "更新プログラムをインストールできません", "更新プログラムのインストールに失敗", "update failed", "windowsupdateclient"],
      exclude: ["windows update completed successfully", "更新プログラムを正常にインストール"],
      context: ["更新", "インストール", "再起動"],
      cause: "更新ファイルの取得失敗、空き容量不足、社内の更新サーバーへの未接続、または更新データの不整合が考えられます。",
      checks: ["PCの空き容量とネットワーク接続を確認する", "VPNが必要な社内運用か確認する", "表示されたエラーコードと更新プログラム名を控える", "再起動待ちの表示がないか確認する"],
      actions: ["作業中のファイルを保存する", "業務時間や社内ルールを確認してから一度再起動する", "再起動後にWindows Updateを一度だけ再確認する"],
      escalate: "同じエラーコードが再発する場合、重要な更新が長期間適用できない場合、または再起動できない業務端末の場合",
      caution: "更新サービスの停止、システムファイルの削除、非公式ツールの使用は行わないでください。"
    },
    {
      id: "service-stopped",
      category: "Windowsサービス",
      title: "必要なWindowsサービスが停止した可能性",
      codes: ["1067", "1053", "event id 7034", "イベント id: 7034", "event id 7000", "イベント id: 7000"],
      keywords: ["service terminated unexpectedly", "service did not respond", "サービスは予期せず終了", "サービスを開始できません", "service failed to start"],
      exclude: ["service started successfully", "サービスは正常に開始"],
      context: ["サービス", "service", "起動", "停止"],
      cause: "アプリやWindows機能が必要とするバックグラウンドサービスが停止し、処理を続けられない可能性があります。",
      checks: ["エラーに表示されたサービス名を控える", "直前にWindows Updateやアプリ更新がなかったか確認する", "同じ機能をほかの利用者が使えるか確認する"],
      actions: ["作業中の内容を保存してアプリを開き直す", "社内ルール上可能ならPCを一度再起動する"],
      escalate: "再起動後も再発する場合、サービス名が不明な場合、または管理者権限を求められる場合",
      caution: "サービスの設定変更や無効化は行わないでください。"
    },
    {
      id: "dotnet-exception",
      category: "アプリ / .NET",
      title: "アプリ内部で処理できない例外が発生した可能性",
      codes: ["0xe0434352", "0xc0000005", "event id 1000", "イベント id: 1000", "event id 1026", "イベント id: 1026"],
      keywords: ["unhandled exception", "未処理の例外", "system.nullreferenceexception", "system.io.exception", ".net runtime", "faulting application"],
      exclude: ["exception was handled", "例外は処理されました"],
      context: ["アプリ", "application", "終了", "クラッシュ", "異常"],
      cause: "アプリ内部の想定外データ、ファイル不整合、必要な部品の不足、またはアプリの不具合によって異常終了した可能性があります。",
      checks: ["エラーが出る直前の操作を控える", "特定のファイルだけで起きるか確認する", "アプリ名、バージョン、例外名、発生時刻を控える", "未保存の作業が復元できるか確認する"],
      actions: ["同じ操作を連続して繰り返さず、まずアプリを通常終了して開き直す", "特定ファイルでのみ起きる場合は元ファイルを保管し、コピーで確認する"],
      escalate: "同じ操作で再現する場合、複数人で起きる場合、またはデータ破損が疑われる場合",
      caution: "元データを上書きしたり、アプリを自己判断で再インストールしたりしないでください。"
    },
    {
      id: "database-connection",
      category: "業務アプリ / データベース",
      title: "業務アプリがデータベースへ接続できていない可能性",
      codes: ["sqlstate 08001", "sqlstate 08004", "ora-12154", "ora-12541", "error 26", "error 40"],
      keywords: ["database connection", "データベースに接続できません", "login failed for user", "sql server does not exist", "could not connect to server", "connection pool"],
      exclude: ["database connection succeeded", "データベース接続に成功"],
      context: ["業務", "アプリ", "sql", "データベース", "ログイン"],
      cause: "データベースサーバーの停止、ネットワークやVPNの問題、接続先設定の違い、または認証エラーが考えられます。",
      checks: ["ほかの画面や業務アプリが使えるか確認する", "同じアプリをほかの人が使えるか確認する", "VPNや社内ネットワークの接続状態を確認する", "表示されたSQLSTATEやエラー番号を控える"],
      actions: ["二重登録を避けるため、保存や送信を繰り返さない", "発生時刻、対象画面、入力した処理の種類を控える"],
      escalate: "保存や登録処理で発生した場合、複数人で発生している場合、または再試行で二重処理の恐れがある場合",
      caution: "接続設定ファイルやデータベースの内容を変更しないでください。"
    }
  ];

  const SAMPLE_LOG = [
    "発生日時: 2026-07-18 09:42:13",
    "操作: \\\\fileserver\\営業部 の月次資料を開こうとした",
    "エラー 0x80070035: ネットワーク パスが見つかりません。",
    "The network path was not found.",
    "VPN: 未接続"
  ].join("\n");

  function normalize(value) {
    return String(value || "").toLowerCase().normalize("NFKC");
  }

  function lineMatches(line, values) {
    const normalizedLine = normalize(line);
    return values.some((value) => normalizedLine.includes(normalize(value)));
  }

  function evaluateRule(rule, log, context) {
    const normalizedLog = normalize(log);
    const normalizedContext = normalize(context);
    if (rule.exclude.some((term) => normalizedLog.includes(normalize(term)))) return null;

    const matchedCodes = rule.codes.filter((term) => normalizedLog.includes(normalize(term)));
    const matchedKeywords = rule.keywords.filter((term) => normalizedLog.includes(normalize(term)));
    const matchedContext = rule.context.filter((term) => normalizedContext.includes(normalize(term)) || normalizedLog.includes(normalize(term)));

    if (matchedCodes.length === 0 && matchedKeywords.length === 0) return null;

    let score = matchedCodes.length * 70;
    score += Math.min(matchedKeywords.length, 4) * 22;
    score += Math.min(matchedContext.length, 2) * 8;
    if (matchedCodes.length > 0 && matchedKeywords.length > 0) score += 18;
    if (matchedKeywords.length >= 2) score += 15;

    const logLines = String(log).split(/\r?\n/);
    const evidence = logLines
      .filter((line) => line.trim() && (lineMatches(line, matchedCodes) || lineMatches(line, matchedKeywords)))
      .slice(0, MAX_EVIDENCE_LINES)
      .map((line) => line.length > 500 ? `${line.slice(0, 500)}…` : line);

    return {
      rule,
      score,
      confidence: score >= 100 ? "high" : score >= 55 ? "medium" : "low",
      evidence,
      matchedCodes,
      matchedKeywords
    };
  }

  function analyzeLog(log, context) {
    return DIAGNOSTIC_RULES
      .map((rule) => evaluateRule(rule, log, context))
      .filter(Boolean)
      .sort((a, b) => b.score - a.score || a.rule.title.localeCompare(b.rule.title, "ja"))
      .slice(0, MAX_RESULTS);
  }

  function confidenceLabel(confidence) {
    return confidence === "high" ? "高" : confidence === "medium" ? "中" : "低";
  }

  function appendTextElement(parent, tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    element.textContent = text;
    parent.appendChild(element);
    return element;
  }

  function appendList(parent, items) {
    const list = document.createElement("ul");
    items.forEach((item) => appendTextElement(list, "li", "", item));
    parent.appendChild(list);
  }

  function createResultBlock(title, content, options) {
    const block = document.createElement("div");
    block.className = `result-block${options && options.full ? " full" : ""}`;
    appendTextElement(block, "h4", "", title);
    if (Array.isArray(content)) appendList(block, content);
    else appendTextElement(block, "p", options && options.caution ? "caution" : "", content);
    return block;
  }

  function createResultCard(result, index) {
    const card = document.createElement("article");
    card.className = "result-card";

    const top = document.createElement("div");
    top.className = "card-top";
    appendTextElement(top, "span", "rank", String(index + 1));
    const titleWrap = document.createElement("div");
    appendTextElement(titleWrap, "p", "category", result.rule.category);
    appendTextElement(titleWrap, "h3", "", result.rule.title);
    top.appendChild(titleWrap);
    appendTextElement(top, "span", `confidence confidence-${result.confidence}`, `可能性：${confidenceLabel(result.confidence)}`);
    card.appendChild(top);

    const body = document.createElement("div");
    body.className = "card-body";
    body.appendChild(createResultBlock("考えられる原因", result.rule.cause, { full: true }));
    body.appendChild(createResultBlock("まず確認すること", result.rule.checks));
    body.appendChild(createResultBlock("安全な対処案", result.rule.actions));
    body.appendChild(createResultBlock("IT担当へ相談する目安", result.rule.escalate, { full: true }));
    body.appendChild(createResultBlock("注意", result.rule.caution, { full: true, caution: true }));

    const evidenceBlock = document.createElement("div");
    evidenceBlock.className = "result-block full";
    appendTextElement(evidenceBlock, "h4", "", "判断の根拠になった行");
    const evidenceList = document.createElement("div");
    evidenceList.className = "evidence-list";
    (result.evidence.length ? result.evidence : ["該当するエラーコードまたは特徴語を検出しました。"]).forEach((line) => {
      appendTextElement(evidenceList, "div", "evidence-line", line);
    });
    evidenceBlock.appendChild(evidenceList);
    body.appendChild(evidenceBlock);

    card.appendChild(body);
    return card;
  }

  function buildUnknownPanel(container) {
    container.replaceChildren();
    appendTextElement(container, "h3", "", "原因候補を十分に絞り込めませんでした");
    appendTextElement(container, "p", "", "ログが短い、製品固有のエラー、または未登録のエラーである可能性があります。次の情報をそろえてIT担当へ相談してください。");
    appendList(container, ["エラーが発生した日時", "直前に行った操作と、期待していた結果", "PC名、アプリ名、アプリのバージョン", "画面に表示されたエラーコードまたはイベントID", "毎回発生するか、特定のファイルだけで発生するか", "ほかの利用者にも同じ症状があるか"]);
    appendTextElement(container, "p", "disclaimer", "パスワード、認証コード、個人情報は問い合わせ文へ含めないでください。");
  }

  function buildFullText(results, context) {
    const lines = ["エラーログ一次診断結果", `診断日時: ${new Date().toLocaleString("ja-JP")}`];
    if (context.trim()) lines.push(`操作・状況: ${context.trim()}`);
    lines.push("");
    if (!results.length) {
      lines.push("原因候補を十分に絞り込めませんでした。", "確認する情報: 発生日時、直前の操作、PC名、アプリ名、エラーコード、再現条件、他の利用者の状況");
    } else {
      results.forEach((result, index) => {
        lines.push(`【候補${index + 1} / 可能性: ${confidenceLabel(result.confidence)}】${result.rule.title}`);
        lines.push(`分類: ${result.rule.category}`);
        lines.push(`原因: ${result.rule.cause}`);
        lines.push("確認:", ...result.rule.checks.map((item) => `- ${item}`));
        lines.push("対処:", ...result.rule.actions.map((item) => `- ${item}`));
        lines.push(`相談の目安: ${result.rule.escalate}`);
        lines.push(`注意: ${result.rule.caution}`);
        lines.push("根拠:", ...result.evidence.map((line) => `- ${line}`), "");
      });
    }
    lines.push("※この結果は完全オフラインのルールベースによる一次切り分けです。最終判断ではありません。");
    return lines.join("\n");
  }

  function buildReportText(results, context) {
    const lines = ["【障害一次報告】", `発生日時: ${new Date().toLocaleString("ja-JP")}`, `操作・状況: ${context.trim() || "未記入"}`];
    if (!results.length) {
      lines.push("診断結果: 原因候補を絞り込めませんでした", "確認希望: エラーコード・イベントIDを含む詳細調査");
    } else {
      lines.push(`主な原因候補: ${results[0].rule.title}`, `分類: ${results[0].rule.category}`, `可能性: ${confidenceLabel(results[0].confidence)}`);
      if (results[0].evidence.length) lines.push("根拠となったログ:", ...results[0].evidence.map((line) => `- ${line}`));
      lines.push(`実施前の注意: ${results[0].rule.caution}`);
    }
    lines.push("再現状況・影響範囲: （ここに追記してください）", "※パスワード・認証コード・不要な個人情報は削除してから送付してください。");
    return lines.join("\n");
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const helper = document.createElement("textarea");
    helper.value = text;
    helper.setAttribute("readonly", "");
    helper.style.position = "fixed";
    helper.style.opacity = "0";
    document.body.appendChild(helper);
    helper.select();
    const succeeded = document.execCommand("copy");
    helper.remove();
    if (!succeeded) throw new Error("copy failed");
  }

  function initialize() {
    const logInput = document.getElementById("logInput");
    const contextInput = document.getElementById("contextInput");
    const characterCount = document.getElementById("characterCount");
    const inputError = document.getElementById("inputError");
    const resultsSection = document.getElementById("resultsSection");
    const resultCards = document.getElementById("resultCards");
    const unknownResult = document.getElementById("unknownResult");
    const resultSummary = document.getElementById("resultSummary");
    const copyStatus = document.getElementById("copyStatus");
    let latestResults = [];

    function updateCount() {
      characterCount.textContent = `${logInput.value.length.toLocaleString("ja-JP")} / ${MAX_LOG_LENGTH.toLocaleString("ja-JP")}文字`;
      characterCount.style.color = logInput.value.length > MAX_LOG_LENGTH ? "var(--danger)" : "";
    }

    function showInputError(message) {
      inputError.textContent = message;
      inputError.hidden = false;
      logInput.classList.add("input-invalid");
      logInput.focus();
    }

    function clearInputError() {
      inputError.textContent = "";
      inputError.hidden = true;
      logInput.classList.remove("input-invalid");
    }

    function runAnalysis() {
      clearInputError();
      copyStatus.textContent = "";
      const log = logInput.value;
      if (!log.trim()) {
        showInputError("解析するエラーログを貼り付けてください。");
        return;
      }
      if (log.length > MAX_LOG_LENGTH) {
        showInputError(`ログが長すぎます。${MAX_LOG_LENGTH.toLocaleString("ja-JP")}文字以下に分けて解析してください。`);
        return;
      }

      latestResults = analyzeLog(log, contextInput.value);
      resultCards.replaceChildren();
      latestResults.forEach((result, index) => resultCards.appendChild(createResultCard(result, index)));
      unknownResult.hidden = latestResults.length > 0;
      if (!latestResults.length) buildUnknownPanel(unknownResult);
      resultSummary.textContent = latestResults.length
        ? `${latestResults.length}件の原因候補が見つかりました。上から可能性が高い順です。`
        : "登録済みのパターンと十分に一致しませんでした。";
      resultsSection.hidden = false;
      resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    async function handleCopy(kind) {
      copyStatus.textContent = "";
      const text = kind === "full" ? buildFullText(latestResults, contextInput.value) : buildReportText(latestResults, contextInput.value);
      try {
        await copyText(text);
        copyStatus.textContent = kind === "full" ? "診断結果をコピーしました。" : "IT担当向け要約をコピーしました。必要事項を追記してください。";
      } catch (error) {
        copyStatus.textContent = "コピーできませんでした。印刷機能または手動選択をご利用ください。";
        copyStatus.style.color = "var(--danger)";
      }
    }

    document.getElementById("sampleButton").addEventListener("click", function () {
      contextInput.value = "共有フォルダを開こうとした";
      logInput.value = SAMPLE_LOG;
      clearInputError();
      updateCount();
      logInput.focus();
    });
    document.getElementById("analyzeButton").addEventListener("click", runAnalysis);
    document.getElementById("clearButton").addEventListener("click", function () {
      contextInput.value = "";
      logInput.value = "";
      latestResults = [];
      resultCards.replaceChildren();
      unknownResult.replaceChildren();
      resultsSection.hidden = true;
      copyStatus.textContent = "";
      clearInputError();
      updateCount();
      contextInput.focus();
    });
    document.getElementById("copyFullButton").addEventListener("click", function () { handleCopy("full"); });
    document.getElementById("copyReportButton").addEventListener("click", function () { handleCopy("report"); });
    document.getElementById("printButton").addEventListener("click", function () { window.print(); });
    logInput.addEventListener("input", function () { clearInputError(); updateCount(); });
    updateCount();
  }

  if (typeof window !== "undefined") {
    window.ErrorLogDiagnostics = { analyzeLog, rules: DIAGNOSTIC_RULES, maxLength: MAX_LOG_LENGTH };
  }
  if (typeof document !== "undefined") {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initialize);
    else initialize();
  }
})();
