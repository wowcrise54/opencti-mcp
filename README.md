# OpenCTI MCP

Частичный перенос из проекта ChatGPT. В [docs](docs/) сохранены ответы из пяти чатов, включая техническое задание, архитектуру и код по этапам. В длинных ответах отмечены места, где инструмент чтения обрезал текст.

В `src/opencti_mcp` вынесены полные блоки кода с известными путями. Сервис графа и его MCP-обёртки взяты из одного этапа. Более поздняя асинхронная версия графа сохранена в [ответе этапа 3](docs/04-graph-async.md) вместе с началом её обёрток.

Точка входа `opencti-mcp` регистрирует инструменты поиска, графа, IoC и записи. Инструменты записи по умолчанию выполняют предварительную проверку (`dry_run=true`). Изменение данных требует включить `OPENCTI_MCP_WRITE_ENABLED=true`, использовать токен с нужными правами и передать `dry_run=false` и `confirm=true`.

- `list_draft_workspaces` показывает доступные черновики, `get_draft_workspaces` читает один черновик по `draft_id`, а `get_draft_entities` возвращает страницу изменённых STIX-сущностей.
- `commit_draft` отправляет черновик на публикацию и возвращает задание OpenCTI. `discard_draft` удаляет черновик и его изменения.
- `delete_entities` (алиас `delete_entitites`) удаляет STIX-объекты по указанным ID и возвращает результат по каждому объекту. `count_by_label` считает доступные STIX-объекты с заданной меткой, при необходимости по указанным типам.
- `get_work_status(work_id)` читает статус и ошибки фонового задания. Используйте ID из ответа `commit_draft`. `list_connectors()` показывает коннекторы. Оба инструмента требуют доступа `MODULES` в OpenCTI.
- `get_opencti_score(entity_id)` читает `x_opencti_score` индикатора или наблюдаемого объекта. `draft_workspaces_number(search)` возвращает `count` и `total` от OpenCTI. Параметр поиска необязателен.
- `export_by_label(label, format)` выгружает все страницы индикаторов, включая неактивные, в JSON или STIX 2. При превышении 2 МБ или 100 страниц инструмент возвращает ошибку. Для таких выгрузок используйте постраничный `export_indicators` с `active_only=false`.
- `get_ioc_evidence(value, observable_type)` возвращает совпавшие наблюдаемые объекты, связанные индикаторы, внешние ссылки и отчёты. Индикаторы ищутся по связям OpenCTI с найденными объектами. Поле `truncated` показывает, что часть совпадений, связей или отчётов осталась за пределами ответа.
- `get_entity_sightings(entity_id, since, until)` возвращает наблюдения, интервалы которых пересекаются с заданным периодом. `search_reports(query, since)` ищет отчёты по тексту и дате публикации. Оба инструмента поддерживают `limit` и `cursor`. Даты передаются в ISO 8601. Дата без времени означает полночь UTC.
- `get_draft_enrichment_summary(draft_id, work_ids)` возвращает страницу изменений черновика и статусы до 25 заданий. Передавайте ID из ответа `enrich_draft_observables`. Статусы относятся к переданным ID, происхождение которых инструмент независимо не проверяет.
- `prepare_incident_ioc_draft(title, source_reference, items, marking_ids)` в предпросмотре показывает план повторного использования и создания IOC. После подтверждения сохраняет черновик с группой IOC и ссылкой на исходный инцидент. При статусе `incomplete` ответ содержит ID черновика для проверки результата перед повторной попыткой.

Выгрузка возвращает одну страницу. Фильтры действительности, оценки и типа применяются к полученной странице, поэтому даже при пустом списке может быть доступен следующий курсор. Экспорт STIX содержит индикаторы без связанных объектов. Пакетный поиск использует существующий поиск наблюдаемых объектов.

## Обогащение и квалификация IoC

| Инструмент | Результат |
| --- | --- |
| `get_available_enrichers(observable_type)` | Активные коннекторы для типа Observable, например `IPv4-Addr`. |
| `enrich_observable(observable_id, connector)`, `bulk_enrich_observables(observable_ids, connector)` | Предпросмотр или запуск для существующих объектов. Укажите точный ID или имя коннектора. Пакетный ответ содержит результат каждой операции, а размер пакета ограничен `OPENCTI_MCP_MAX_BULK_WRITE`. |
| `get_enrichment_results(work_id)` | Статус, коннектор, сообщения и ошибки задания. Используйте `work_id` из ответа со статусом `queued`. Сохранённые данные доступны через чтение Observable и его связей. При `unconfirmed` проверьте историю заданий перед повтором. |
| `get_ioc_verdict(value, observable_type)`, `bulk_ioc_verdict(items)` | Вердикт и основания, score OpenCTI, связанные индикаторы, наблюдения, источники и доступные задания обогащения. Пакет принимает до 25 пар `{value, observable_type}`. |
| `get_ioc_provenance(value, observable_type)` | Авторы, создатели записей в OpenCTI, исходные STIX ID, внешние ссылки и связанные отчёты. |
| `get_indicator_lifecycle(indicator_id)`, `get_indicator_decay_history(indicator_id)` | Состояние жизненного цикла, даты действия, флаги отзыва и обнаружения, статус workflow, текущая оценка и сохранённые точки decay при наличии. |
| `promote_observable_to_indicator(observable_id)` | Нативное создание Indicator из существующего Observable. |
| `create_sighting(entity_id, where_sighted_id)`, `update_sighting(sighting_id)` | Регистрация и обновление наблюдений с поддержкой дат ISO 8601, количества и описания. При создании можно передать автора и маркировки. |
| `mark_false_positive(sighting_id, reason)` | Установка отрицательной квалификации у выбранного Sighting с причиной в журнале изменений OpenCTI. |

`malicious` требует действующего связанного Indicator с confidence от 75 и положительного Sighting именно этого Indicator. При конфликте наблюдений или неполной выборке эти признаки дают `suspicious`. Действующий Indicator или положительный Sighting по отдельности тоже дают `suspicious`. `false_positive` требует отрицательного Sighting, отсутствия положительных и действующих индикаторов, а также полной проверенной выборки. Высокий score сам по себе и отсутствие совпадений дают `unknown`, за исключением случаев, когда другие доказательства определяют вердикт.

Вердикт использует точный поиск Observable и связанные с ним в OpenCTI Indicators. Он читает до 25 наблюдений на сущность для максимум 20 сущностей. Поле `evidence_incomplete` показывает усечение этой выборки или ошибку чтения наблюдений. История заданий читается отдельно по каждому найденному Observable в пределах 10 последних записей. Например, для синтетического `192.0.2.45` с действующим Indicator и противоречащими друг другу Sightings ответ содержит `verdict: suspicious` и `reasons: ["conflicting_sightings"]`.

## Расширенный граф и корреляция

| Инструмент | Результат |
| --- | --- |
| `find_relationship_path(source_id, target_id)` | Кратчайший путь в исследованной части графа с исходными направлениями и ID связей. По умолчанию поиск идёт в обе стороны на глубину до трёх переходов. |
| `find_common_neighbors(entity_ids)` | Прямые соседи всех указанных сущностей со связями для каждой из них. |
| `find_shared_infrastructure(entity_ids)` | Общие прямые соседи инфраструктурных типов, включая IP, домены, URL, автономные системы и сертификаты. |
| `correlate_iocs(iocs)` | Сопоставление от двух до пяти объектов `{value, observable_type}` по наблюдаемым объектам, индикаторам и отчётам. В `shared` указаны индексы входных IoC с общим объектом. |
| `get_entity_timeline(entity_id)` | Даты сущности, связей и sightings в UTC, от новых к старым. Поле `field` указывает происхождение каждой даты. |
| `get_relationship_evidence(relationship_id)` | Автор, маркировки, внешние источники и контейнеры, в которых упоминается связь. |
| `explain_inferred_relationship(relationship_id)` | Признак `is_inferred`, правила OpenCTI и доступные объекты, на которых основан вывод. |
| `get_container_correlations(container_id, limit, cursor)` | Страница отчётов и кейсов с общими Indicators или Observables по штатной корреляции OpenCTI. |
| `export_threat_graph(entity_id, format)` | `data.content` содержит JSON-объект графа, строку GraphML или STIX 2.1 Bundle с сериализованными объектами OpenCTI. |

Поиск соседей читает до `limit` связей на сущность. Хронология читает до `limit` связей и до `limit` sightings. При `truncated=true` пустой результат означает отсутствие совпадений в просмотренной выборке. Экспорт охватывает найденный подграф. STIX-объекты могут ссылаться на объекты за его пределами.

## Специализированная CTI-аналитика

- `get_threat_actor_profile`, `get_intrusion_set_profile`, `get_malware_profile`, `get_campaign_profile` и `get_infrastructure_profile` принимают ID сущности. Профиль включает доступные атрибуты её типа и страницу выбранных связей.
- `get_threat_actor_iocs` и `get_malware_iocs` возвращают индикаторы, их выражения и пути из ID связей. Для Threat Actor или Intrusion Set проверяются прямые связи и связи через максимум пять объектов Malware или Infrastructure. Учитываются `indicates` и `related-to`, поэтому тип связи стоит проверять перед использованием индикатора.
- `get_targeted_sectors` и `get_targeted_countries` возвращают цели по исходящим связям `targets`. `get_threat_landscape` группирует страницу таких связей по странам и отраслям. Если переданы оба списка ID, выбираются указанные страны или отрасли. `since` и `until` ограничивают время начала связи. Дата без времени означает полночь UTC.
- `compare_threat_actors` сопоставляет цели, техники и инструменты двух группировок по ID. `get_diamond_model` распределяет исходную сущность и ближайшие связи по компонентам «противник», «возможности», «инфраструктура» и «жертва». Поле `truncated` показывает, что результат построен по неполной выборке.

Профили, целевые страны и отрасли и ландшафт поддерживают `limit` и `cursor`. Счётчики ландшафта относятся к текущей странице связей.

## MITRE ATT&CK

- `get_attack_technique(technique_id)` ищет точный MITRE ID, например `T1059.001`. `search_attack_techniques(query)` ищет по названию или точному ID. Результаты включают тактики, платформы, статус отзыва и родительский MITRE ID подтехники.
- Для обзора группировки вызовите `get_entity_ttps(entity_id, include_defenses=true)`. Ответ включает техники по связям `uses`, меры по `mitigates` и связанные правила обнаружения по `indicates`. Правила содержат тип, исходное выражение и статус отзыва. Для техник и мер с правилами используются отдельные признаки усечения.
- `get_actors_by_technique`, `get_malware_by_technique`, `get_technique_mitigations` и `get_detection_rules_by_technique` принимают MITRE ID и возвращают страницу связей с ID для проверки. При фильтрации записей продолжайте по `pagination.next_cursor`, даже если текущая страница пуста.
- `get_attack_matrix(entity_ids, domain)` строит матрицу по тактикам для внутренних ID OpenCTI и поддерживает пагинацию. `compare_ttp_profiles(entity_a_id, entity_b_id)` сравнивает две выборки техник по MITRE ID.
- `export_attack_navigator(entity_ids, name, domain)` возвращает слой 4.5 в поле `data`. Сохраните содержимое `data` как JSON и импортируйте этот файл в Navigator. Оценка равна числу выбранных сущностей со связью на технику. Метаданные слоя показывают, когда достигнут лимит связей или когда для части техник отсутствует привязка к домену.

Для матрицы и экспорта доступны `enterprise-attack`, `mobile-attack` и `ics-attack`. Сопоставление техник с тактиками использует разметку ATT&CK в OpenCTI.

## Справочники и метаданные

- Перед вызовом `create_indicator`, `create_observable`, `create_relationship` или `prepare_incident_ioc_draft` подберите маркировку через `list_marking_definitions(search="TLP")` и передайте её `id` в `marking_ids`. Список учитывает разрешённые маркировки подключённой учётной записи.
- `list_labels` и `list_identities` ищут метки и источники по тексту. `list_entity_types` перечисляет типы, а `get_entity_schema(entity_type)` возвращает их атрибуты. `list_relationship_types(source_type, target_type)` возвращает типы направленных STIX core-связей для указанной пары. Списки меток, маркировок, идентичностей и типов поддерживают `limit` и `cursor`.
- `list_workflow_statuses(entity_type)` возвращает статусы workflow и их ID. `set_entity_status(entity_id, status_id)` сверяет выбранный статус с типом объекта при исполнении.
- `get_external_references(entity_id)` читает до 100 привязанных источников и выставляет `truncated`, если доступно больше. `add_external_reference` привязывает источник по названию и URL или внешнему ID. `create_label` создаёт метку или возвращает существующую.
- `get_current_user` возвращает данные подключённой учётной записи, её права и разрешённые маркировки. `get_server_capabilities` возвращает версию OpenCTI, список инструментов MCP и состояние записи.

## Жизненный цикл STIX

| Инструмент | Параметры и результат |
| --- | --- |
| `update_entity` | `entity_id`, `changes` с полями `name`, `description`, `confidence` для STIX domain object. Наличие поля зависит от типа объекта. |
| `update_indicator` | `indicator_id` и любое сочетание `pattern`, `confidence`, `score`, `valid_until`. |
| `update_observable` | `observable_id`, `changes` с полями `x_opencti_description`, `x_opencti_score`, `value` для поддерживаемых IP, доменов, имён хостов и URL, либо `name` и `size` для `StixFile`. |
| `update_relationship` | `relationship_id`, `changes` с полями `description`, `confidence`, `start_time`, `stop_time` для STIX core relationship. |
| `delete_relationship` | Удаляет одну STIX core relationship по `relationship_id`. |
| `remove_label` | Снимает метку по точному `label_name` с объекта `entity_id`. Запись метки сохраняется. |
| `bulk_remove_labels` | Снимает каждую метку из `label_names` с каждого объекта из `entity_ids`. Возвращает статус каждой пары и `complete`. Лимит записи применяется к числу пар. |
| `set_entity_score`, `set_entity_confidence` | Принимают `entity_id` и соответственно `score` или `confidence` от 0 до 100 для типов с таким атрибутом. |
| `revoke_indicator` | Устанавливает `revoked=true` на `indicator_id`. |
| `find_duplicate_entities` | Ищет кандидатов того же типа по имени или значению объекта `entity_id`. Поддерживает `limit` и `cursor`. |
| `merge_entities` | Объединяет явные `source_ids` в сохраняемый `target_id`. Все объекты должны иметь один тип. |
| `get_entity_history` | Читает доступные события изменения объекта `entity_id` от новых к старым. Поддерживает `limit` и `cursor`. Объём истории зависит от журнала и прав токена. |

Предпросмотр операций записи показывает параметры запроса. При исполнении MCP проверяет тип объекта и запрашивает изменение в OpenCTI. Даты передаются в ISO 8601 с часовым поясом. При статусе `unconfirmed` в пакетном снятии меток проверьте состояние объекта перед повтором.

## Развёртывание рядом с OpenCTI

Compose подключает MCP-контейнер к существующей сети OpenCTI на удалённом хосте. В `.env` на этом хосте задайте `OPENCTI_DOCKER_NETWORK` с именем сети, `OPENCTI_URL` с адресом по Docker DNS и `OPENCTI_API_TOKEN` с токеном отдельной учётной записи OpenCTI для чтения. Если внутренний адрес использует HTTP, задайте `OPENCTI_ALLOW_HTTP=true`.

Docker Compose запускает MCP по Streamable HTTP на `/mcp`. Добавьте в `.env` отдельный токен для MCP-клиента, сгенерированный командой `openssl rand -hex 32`.

Для прямого доступа из доверенной сети укажите IP Docker-хоста, на котором должен слушать порт, и значение HTTP-заголовка `Host`, с которым будет обращаться клиент. Например:

```dotenv
OPENCTI_MCP_BIND_IP=192.0.2.10
OPENCTI_MCP_HTTP_PORT=8000
OPENCTI_MCP_HTTP_HOST=192.0.2.10:8000
OPENCTI_MCP_HTTP_TOKEN=<сгенерированный токен>
```

Запустите `docker compose up -d --build opencti-mcp`. В MCP-клиенте выберите Streamable HTTP, задайте URL `http://192.0.2.10:8000/mcp` и заголовок `Authorization: Bearer <сгенерированный токен>`.

Для доступа через интернет оставьте привязку порта к `127.0.0.1` и настройте HTTPS на обратном прокси на Docker-хосте. Передайте заголовки `Authorization` и `Host` от клиента и укажите внешний домен в `OPENCTI_MCP_HTTP_HOST`.

Для клиентов с `stdio` остаётся команда `docker compose run --rm -T -e OPENCTI_MCP_TRANSPORT=stdio opencti-mcp`.
