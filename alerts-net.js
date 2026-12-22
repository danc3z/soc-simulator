// SOC Simulator: network alerts (NGFW, IDS, DNS). host = destination, src = source.
(function () {
  const R = (ru, en) => ({ ru, en });

  window.ALERTS = (window.ALERTS || []).concat([
    {
      id: "net-001", topic: "net", severity: "high", ruleId: "NET-SCAN-002",
      rule: R("Сканирование портов внутри сети", "Internal port scan"),
      query: "source=NGFW | stats dc(dst_port) as ports, dc(dst_ip) as hosts by src_ip | where ports > 100",
      hist: { start: "16:08", step: 1, data: [0, 0, 14200, 16100, 15800, 15100, 0, 0, 0, 0] },
      events: [
        { t: "16:10:01", eid: "TRAFFIC", host: "10.10.3.10", user: "", src: "10.10.30.88", info: "TCP SYN dst_port=21 action=deny" },
        { t: "16:10:01", eid: "TRAFFIC", host: "10.10.3.10", user: "", src: "10.10.30.88", info: "TCP SYN dst_port=22 action=deny" },
        { t: "16:10:01", eid: "TRAFFIC", host: "10.10.3.11", user: "", src: "10.10.30.88", info: "TCP SYN dst_port=445 action=allow" },
        { t: "16:10:02", eid: "TRAFFIC", host: "10.10.3.12", user: "", src: "10.10.30.88", info: "TCP SYN dst_port=3389 action=deny" },
        { more: R("ещё 61 200 соединений за 4 мин: 1 024 порта на 60 хостах серверного сегмента", "61,200 more connections in 4 min: 1,024 ports on 60 hosts in the server segment") }
      ],
      enrich: [
        { title: R("Актив", "Asset"), name: "10.10.30.88", rows: [
          [R("Имя", "Name"), "NB-SALES-21"],
          [R("Владелец", "Owner"), R("p.sokolov, продажи", "p.sokolov, sales")]
        ]},
        { title: R("Сеть", "Network"), name: "10.10.3.0/24", rows: [
          [R("Сегмент", "Segment"), R("серверы", "servers")],
          [R("Разрешённые сканеры", "Authorized scanners"), "SCANNER01 (10.10.9.5)"]
        ]},
        { title: R("EDR", "EDR"), name: "NB-SALES-21", rows: [
          [R("Новые процессы", "New processes"), R("неподписанный исполняемый файл в Temp, 16:08", "unsigned executable in Temp, 16:08")]
        ]}
      ],
      verdict: "attack", actions: ["isolate", "escalate"],
      mitre: "T1046 Network Service Discovery",
      explain: {
        ru: "Ноутбук менеджера продаж за 4 минуты перебрал 1 024 порта на 60 серверах. Это разведка, и делает её не человек, а инструмент, запущенный за пару минут до начала. Разрешённый сканер в компании другой. Изолировать NB-SALES-21 и эскалировать. Если играл раньше, ты уже видел этот ноутбук в Kerberoasting: в реальной смене такие связи между инцидентами и надо замечать.",
        en: "A sales manager's laptop hit 1,024 ports on 60 servers in 4 minutes. This is reconnaissance, done not by a human but by a tool launched minutes earlier. The company's authorized scanner is a different host. Isolate NB-SALES-21 and escalate. If you played before, you met this laptop in the Kerberoasting incident: on a real shift, connecting incidents like this is exactly the job."
      }
    },
    {
      id: "net-002", topic: "net", severity: "high", ruleId: "NET-C2-005",
      rule: R("Периодические соединения (beaconing)", "Periodic connections (beaconing)"),
      query: "source=NGFW action=allow dst_zone=internet | beacon_score(src_ip, dst_ip) > 0.9",
      hist: { start: "03:40", step: 5, data: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1] },
      events: [
        { t: "04:00:03", eid: "TRAFFIC", host: "203.0.113.200", user: "", src: "10.10.21.43", info: "TCP 443 SNI=api.weather-sync.example bytes_out=412 bytes_in=1180 action=allow" },
        { t: "04:05:04", eid: "TRAFFIC", host: "203.0.113.200", user: "", src: "10.10.21.43", info: "TCP 443 SNI=api.weather-sync.example bytes_out=409 bytes_in=1180 action=allow" },
        { t: "04:10:03", eid: "TRAFFIC", host: "203.0.113.200", user: "", src: "10.10.21.43", info: "TCP 443 SNI=api.weather-sync.example bytes_out=415 bytes_in=1180 action=allow" },
        { more: R("ещё 214 сессий с 21.12 10:00, интервал 300 с ± 2 с, размер почти не меняется", "214 more sessions since 21.12 10:00, 300 s ± 2 s apart, nearly constant size") }
      ],
      enrich: [
        { title: R("Актив", "Asset"), name: "10.10.21.43", rows: [
          [R("Имя", "Name"), "WS-HR-03"],
          [R("Роль", "Role"), R("рабочая станция, отдел кадров", "workstation, HR")],
          [R("Сеанс пользователя", "User session"), R("заблокирован с 19:02", "locked since 19:02")]
        ]},
        { title: R("Домен", "Domain"), name: "api.weather-sync.example", rows: [
          [R("Регистрация", "Registered"), "19.12.2026"],
          [R("Категория", "Category"), R("не определена", "uncategorized")],
          [R("Обращается хостов в компании", "Hosts in company"), "1"]
        ]}
      ],
      verdict: "attack", actions: ["isolate", "escalate", "block_ip"],
      mitre: "T1071.001 Web Protocols, T1573 Encrypted Channel",
      explain: {
        ru: "Человек так не ходит в интернет: ровно раз в 5 минут, одинаковыми порциями, ночью при заблокированном сеансе. Это автоматическая связь вредоноса с сервером управления (beaconing). Домен зарегистрирован три дня назад, обращается к нему один хост в компании. Изолировать WS-HR-03, эскалировать, заблокировать IP и домен.",
        en: "Humans do not browse like this: exactly every 5 minutes, same-size chunks, at night with the session locked. This is malware calling its command-and-control server (beaconing). The domain was registered three days ago and only one host in the company talks to it. Isolate WS-HR-03, escalate, block the IP and domain."
      }
    },
    {
      id: "net-003", topic: "net", severity: "high", ruleId: "DNS-TUN-001",
      rule: R("Аномальные DNS-запросы", "Anomalous DNS queries"),
      query: "source=DNS | eval len=len(query) | stats count, avg(len) by src_ip, domain | where count > 1000 AND avg(len) > 50",
      hist: { start: "01:00", step: 5, data: [12, 14, 3180, 3240, 3200, 3260, 3190, 3220, 3210, 3170, 3230, 3200] },
      events: [
        { t: "01:12:00", eid: "DNS", host: "DNS01", user: "", src: "10.10.20.31", info: "query=aGVsbG8tZnJvbS1hY2MxNS1leHBvcnQ.t1.cdn-telemetry.example type=TXT rcode=NOERROR" },
        { t: "01:12:00", eid: "DNS", host: "DNS01", user: "", src: "10.10.20.31", info: "query=MDAwMS1jbGllbnRzLWJhc2UtcGFydDAx.t1.cdn-telemetry.example type=TXT rcode=NOERROR" },
        { t: "01:12:01", eid: "DNS", host: "DNS01", user: "", src: "10.10.20.31", info: "query=MDAwMi1jbGllbnRzLWJhc2UtcGFydDAy.t1.cdn-telemetry.example type=TXT rcode=NOERROR" },
        { more: R("ещё 38 400 TXT-запросов за 1 ч к *.t1.cdn-telemetry.example, средняя длина имени 61 символ", "38,400 more TXT queries in 1 h to *.t1.cdn-telemetry.example, average name length 61") }
      ],
      enrich: [
        { title: R("Актив", "Asset"), name: "10.10.20.31", rows: [
          [R("Имя", "Name"), "WS-ACC-15"],
          [R("Роль", "Role"), R("рабочая станция, бухгалтерия", "workstation, accounting")],
          [R("Обычно DNS-запросов", "Usual DNS queries"), R("200-500 в час", "200-500 per hour")]
        ]},
        { title: R("Домен", "Domain"), name: "cdn-telemetry.example", rows: [
          [R("Регистрация", "Registered"), "20.12.2026"],
          [R("Авторитетный NS", "Authoritative NS"), "ns1.cdn-telemetry.example"]
        ]}
      ],
      verdict: "attack", actions: ["isolate", "escalate"],
      mitre: "T1071.004 DNS, T1048 Exfiltration Over Alternative Protocol",
      explain: {
        ru: "Десятки тысяч TXT-запросов с длинными случайными поддоменами к свежему домену со своим NS: это DNS-туннель. Данные кодируют в имена поддоменов, и они уходят наружу даже там, где интернет закрыт. Скопируй первую часть имени в декодер Base64: там прямо написано, что выгружается база клиентов. Изолировать WS-ACC-15, эскалировать, заблокировать домен на DNS.",
        en: "Tens of thousands of TXT queries with long random subdomains to a fresh domain with its own NS: a DNS tunnel. Data is encoded into subdomain names and leaves even where internet access is closed. Paste the first label into the Base64 decoder: it says plainly that the customer database is being exported. Isolate WS-ACC-15, escalate, block the domain on DNS."
      }
    },
    {
      id: "net-004", topic: "net", severity: "high", ruleId: "IDS-TROJ-013",
      rule: R("Сигнатура IDS: связь с сервером управления", "IDS signature: command-and-control check-in"),
      query: "source=IDS severity>=2 signature=\"*CnC*\"",
      hist: { start: "09:10", step: 1, data: [0, 0, 0, 0, 0, 210, 330, 240, 120, 40, 0, 0] },
      events: [
        { t: "09:15:22", eid: "sid:9001844", host: "198.51.100.150", user: "", src: "10.10.30.12", info: "\"Possible Trojan CnC Checkin\" GET http://upd.av-vendor.example/update/check?id=7f3a&ver=12.4 UA=\"AVUpdater/12.4\"" },
        { t: "09:15:22", eid: "sid:9001844", host: "198.51.100.150", user: "", src: "10.10.30.13", info: "\"Possible Trojan CnC Checkin\" GET http://upd.av-vendor.example/update/check?id=91c0&ver=12.4 UA=\"AVUpdater/12.4\"" },
        { t: "09:15:23", eid: "sid:9001844", host: "198.51.100.150", user: "", src: "10.10.30.14", info: "\"Possible Trojan CnC Checkin\" GET http://upd.av-vendor.example/update/check?id=c2d8&ver=12.4 UA=\"AVUpdater/12.4\"" },
        { more: R("ещё 940 срабатываний с 940 хостов за 10 мин", "940 more hits from 940 hosts in 10 min") }
      ],
      enrich: [
        { title: R("Домен", "Domain"), name: "upd.av-vendor.example", rows: [
          [R("Назначение", "Purpose"), R("сервер обновлений корпоративного антивируса", "corporate antivirus update server")],
          [R("Прокси", "Proxy"), R("в белом списке", "allowlisted")]
        ]},
        { title: R("EDR на хостах", "EDR on hosts"), name: "AVUpdater.exe", rows: [
          [R("Подпись", "Signature"), R("поставщик антивируса, валидна", "antivirus vendor, valid")]
        ]},
        { title: R("Правило IDS", "IDS rule"), name: "sid:9001844", rows: [
          [R("Добавлено", "Added"), "21.12 23:00"],
          [R("Условие", "Condition"), R("любой GET /update/check?id=", "any GET /update/check?id=")]
        ]}
      ],
      verdict: "fp", actions: ["close"],
      mitre: "",
      explain: {
        ru: "Новая сигнатура IDS, добавленная вчера, слишком широкая: ловит любой GET /update/check?id=. Под неё попал сервер обновлений корпоративного антивируса. 940 хостов одновременно, подписанный процесс-обновлятор, домен в белом списке. Так выглядит не эпидемия, а плановое обновление. Ложное срабатывание. Закрыть и отправить сигнатуру на доработку.",
        en: "A new IDS signature added yesterday is too broad: it matches any GET /update/check?id=. The corporate antivirus update server fell under it. 940 hosts at once, a signed updater process, an allowlisted domain. That is not an outbreak but a scheduled update. False positive. Close it and send the signature back for tuning."
      }
    },
    {
      id: "net-005", topic: "net", severity: "high", ruleId: "NET-EXFIL-003",
      rule: R("Большой объём исходящего трафика", "Large outbound data transfer"),
      query: "source=NGFW dst_zone=internet | stats sum(bytes_out) by src_ip, dst_ip | where sum > 50GB",
      hist: { start: "00:45", step: 15, data: [0, 4, 13, 14, 14, 13, 14, 13, 14, 10, 0, 0] },
      events: [
        { t: "01:00:04", eid: "TRAFFIC", host: "198.51.100.80", user: "", src: "10.10.1.15", info: "TCP 443 app=ssl session=start action=allow" },
        { t: "03:42:10", eid: "TRAFFIC", host: "198.51.100.80", user: "", src: "10.10.1.15", info: "TCP 443 app=ssl session=end bytes_out=128.4GB duration=2h42m" }
      ],
      enrich: [
        { title: R("Актив", "Asset"), name: "10.10.1.15", rows: [
          [R("Имя", "Name"), "BACKUP01"],
          [R("Роль", "Role"), R("сервер резервного копирования", "backup server")]
        ]},
        { title: R("IP-адрес", "IP address"), name: "198.51.100.80", rows: [
          [R("Владелец", "Owner"), R("облачный провайдер резервного копирования (договор)", "cloud backup provider (contract)")]
        ]},
        { title: R("История", "History"), name: "90 дн / 90 days", rows: [
          [R("Такие же передачи", "Same transfers"), R("каждую ночь в 01:00, 110-140 ГБ", "every night at 01:00, 110-140 GB")]
        ]},
        { title: R("Регламент", "Procedure"), name: "РК-03", rows: [
          [R("Описание", "Description"), R("ежедневная выгрузка копий за пределы площадки", "daily offsite backup copy")]
        ]}
      ],
      verdict: "benign", actions: ["close"],
      mitre: "",
      explain: {
        ru: "128 ГБ наружу звучит страшно, но всё сходится: сервер резервного копирования, провайдер по договору, регламент, и так каждую ночь 90 дней подряд с похожим объёмом. Это шум. Закрыть и добавить пару BACKUP01 и 198.51.100.80 в исключения правила. Насторожиться стоило бы, если бы объём резко вырос или адрес назначения сменился.",
        en: "128 GB going out sounds scary, but everything matches: the backup server, a contracted provider, a written procedure, and the same every night for 90 days with similar volume. Benign. Close it and exclude the BACKUP01 and 198.51.100.80 pair from the rule. It would be worth worrying if the volume jumped or the destination changed."
      }
    },
    {
      id: "net-006", topic: "net", severity: "critical", ruleId: "NET-LAT-004",
      rule: R("Массовые подключения по SMB с рабочей станции", "Mass SMB connections from a workstation"),
      query: "source=NGFW dst_port=445 src_zone=users dst_zone=users | stats dc(dst_ip) by src_ip | where dc > 10",
      hist: { start: "05:00", step: 1, data: [0, 0, 14, 16, 0, 0, 0, 0, 0, 0] },
      events: [
        { t: "05:02:11", eid: "TRAFFIC", host: "10.10.20.11", user: "", src: "10.10.20.57", info: "TCP 445 action=allow bytes_out=1.2MB" },
        { t: "05:02:13", eid: "TRAFFIC", host: "10.10.20.12", user: "", src: "10.10.20.57", info: "TCP 445 action=allow bytes_out=1.2MB" },
        { t: "05:02:14", eid: "TRAFFIC", host: "10.10.20.13", user: "", src: "10.10.20.57", info: "TCP 445 action=allow bytes_out=1.2MB" },
        { more: R("ещё 27 хостов за 2 мин, на каждый около 1,2 МБ", "27 more hosts in 2 min, about 1.2 MB to each") }
      ],
      enrich: [
        { title: R("Актив", "Asset"), name: "10.10.20.57", rows: [
          [R("Имя", "Name"), "WS-ACC-14"],
          [R("Роль", "Role"), R("рабочая станция, бухгалтерия", "workstation, accounting")]
        ]},
        { title: R("Политика", "Policy"), name: "SMB", rows: [
          [R("Обмен между ПК", "PC-to-PC sharing"), R("не используется, файлы на SRV-FILE01", "not used, files live on SRV-FILE01")]
        ]},
        { title: R("EDR на целевых хостах", "EDR on target hosts"), name: "05:02-05:04", rows: [
          [R("События", "Events"), R("создание службы со случайным именем на 9 хостах", "randomly named service created on 9 hosts")]
        ]}
      ],
      verdict: "attack", actions: ["isolate", "escalate"],
      mitre: "T1021.002 SMB/Windows Admin Shares, T1570 Lateral Tool Transfer",
      explain: {
        ru: "Рабочая станция бухгалтерии в 5 утра за 2 минуты подключилась по SMB к 30 соседним ПК и на каждый закинула одинаковый файл примерно 1,2 МБ, а на части хостов тут же появились службы со случайными именами. Это горизонтальное перемещение, возможно, начало шифровальщика. Изолировать WS-ACC-14 немедленно, эскалировать, проверить все целевые хосты.",
        en: "An accounting workstation at 5 AM connected over SMB to 30 neighboring PCs in 2 minutes, dropped the same ~1.2 MB file on each, and randomly named services appeared on some of them right away. This is lateral movement, possibly the start of ransomware. Isolate WS-ACC-14 immediately, escalate, check every target host."
      }
    },
    {
      id: "net-007", topic: "net", severity: "high", ruleId: "NET-SCAN-002",
      rule: R("Сканирование портов внутри сети", "Internal port scan"),
      query: "source=NGFW | stats dc(dst_port) as ports, dc(dst_ip) as hosts by src_ip | where ports > 100",
      hist: { start: "09:55", step: 5, data: [0, 2300, 2300, 2300, 2300, 2300, 2300, 2300, 2300, 2300, 2300, 2300] },
      events: [
        { t: "10:00:00", eid: "TRAFFIC", host: "10.10.50.1", user: "", src: "10.10.1.30", info: "ICMP echo-request action=allow" },
        { t: "10:00:00", eid: "TRAFFIC", host: "10.10.50.2", user: "", src: "10.10.1.30", info: "UDP dst_port=161 action=allow" },
        { t: "10:00:01", eid: "TRAFFIC", host: "10.10.50.3", user: "", src: "10.10.1.30", info: "TCP dst_port=10050 action=allow" },
        { more: R("ещё 2 300 соединений за 1 мин к подсети 10.10.50.0/24, повторяется каждые 5 мин", "2,300 more connections in 1 min to 10.10.50.0/24, repeating every 5 min") }
      ],
      enrich: [
        { title: R("Актив", "Asset"), name: "10.10.1.30", rows: [
          [R("Имя", "Name"), "MON01"],
          [R("Роль", "Role"), R("система мониторинга (Zabbix)", "monitoring system (Zabbix)")]
        ]},
        { title: R("Service Desk", "Service Desk"), name: "CHG-1058", rows: [
          [R("Статус", "Status"), R("выполнена", "completed")],
          [R("Описание", "Description"), R("подключение новой подсети склада 10.10.50.0/24 к мониторингу", "add the new warehouse subnet 10.10.50.0/24 to monitoring")],
          [R("Дата", "Date"), "22.12 10:00"]
        ]}
      ],
      verdict: "benign", actions: ["close"],
      mitre: "",
      explain: {
        ru: "То же правило, что и с ноутбуком продаж, но картина другая. Источник это сервер мониторинга, порты типичные для мониторинга (ICMP, SNMP 161, агент 10050), ровный повтор каждые 5 минут, и сегодня новую подсеть по заявке добавили в мониторинг. Это шум. Закрыть и добавить MON01 в исключения правила для этих портов.",
        en: "Same rule as the sales laptop, but a different picture. The source is the monitoring server, the ports are typical monitoring ones (ICMP, SNMP 161, agent 10050), a steady repeat every 5 minutes, and a new subnet was added to monitoring today under a change. Benign. Close it and exclude MON01 from the rule for those ports."
      }
    }
  ]);
})();
