"""Unit & integration tests for the v6.2 Agent Memory Palace (ADR-009)."""
from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import agent_policy
from memory_palace import DEFAULT_ROOMS, MemoryPalace, classify_room
import server
from vault_index import VaultIndex


class MemoryPalaceCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for col in ('projects', 'notes', 'cats', 'sheets'):
            (self.root / 'src' / 'content' / col).mkdir(parents=True, exist_ok=True)
        (self.root / 'src' / 'data').mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / '.vault_index.sqlite'
        self.rooms_file = self.root / 'src' / 'data' / 'palace-rooms.json'
        self.sparks_file = self.root / 'src' / 'data' / 'sparks.json'
        self.memory_file = self.root / 'src' / 'data' / 'noir-memory.json'

        self.rooms_file.write_text(json.dumps(DEFAULT_ROOMS, ensure_ascii=False), encoding='utf-8')

        # Public note in ai-llm linking to a private draft!
        (self.root / 'src' / 'content' / 'notes' / 'local-rag.md').write_text(
            '---\n'
            'title: Local RAG Pipeline\n'
            'date: 2026-12-20\n'
            'type: engineering\n'
            'summary: Hybrid SQLite FTS5 memory retrieval for Noir.\n'
            'tags: [llm, rag, sqlite, local-ai]\n'
            'draft: false\n'
            '---\n'
            'We connect this to [[secret-roadmap]] and [[cat-care]].\n',
            encoding='utf-8',
        )

        # Private draft note in daily-life
        (self.root / 'src' / 'content' / 'notes' / 'secret-roadmap.md').write_text(
            '---\n'
            'title: Secret Personal Roadmap\n'
            'date: 2026-12-21\n'
            'type: diary\n'
            'summary: Confidential private unicorn plans.\n'
            'tags: [personal, secret, llm, sqlite]\n'
            'draft: true\n'
            '---\n'
            'UnicornTokenPrivate999 belongs strictly to the owner.\n',
            encoding='utf-8',
        )

        # Public note in cats-home
        (self.root / 'src' / 'content' / 'notes' / 'cat-care.md').write_text(
            '---\n'
            'title: Noir Cat Care Notes\n'
            'date: 2026-12-18\n'
            'type: engineering\n'
            'room: cats-home\n'
            'summary: Feeding and kitty avatar motion notes.\n'
            'tags: [cat, noir, httyc]\n'
            'draft: false\n'
            '---\n'
            'Noir loves chasing yarn balls and leaping across graph nodes.\n',
            encoding='utf-8',
        )

        # Public note in physics-research
        (self.root / 'src' / 'content' / 'notes' / 'disk-sim.md').write_text(
            '---\n'
            'title: Protoplanetary Disk Simulation\n'
            'date: 2026-12-10\n'
            'type: engineering\n'
            'summary: Radiative transfer for HD163296.\n'
            'tags: [physics, astro, disk, simulation]\n'
            'draft: false\n'
            '---\n'
            'Numerical analysis of spiral arms in circumstellar disks.\n',
            encoding='utf-8',
        )

        # Unlinked public note sharing >=2 tags with local-rag for corridor proposal
        (self.root / 'src' / 'content' / 'projects' / 'agent-bench.md').write_text(
            '---\n'
            'title: Agent Benchmark Suite\n'
            'date: 2026-12-15\n'
            'category: applied-ai\n'
            'summary: Latency and retrieval benchmark for local LLM tools.\n'
            'tags: [llm, rag, benchmark]\n'
            'featured: true\n'
            '---\n'
            'Measures tool-calling accuracy on local llama.cpp endpoints.\n',
            encoding='utf-8',
        )

        now = dt.datetime.now(dt.timezone.utc)
        old_40d = (now - dt.timedelta(days=40)).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
        now_iso = now.replace(microsecond=0).isoformat().replace('+00:00', 'Z')
        self.sparks_file.write_text(json.dumps([
            {'id': 'sp1', 'text': 'Idea: build nightly sleep consolidation for LLM sparks', 'tags': ['llm', 'memory'], 'status': 'inbox', 'createdAt': now_iso},
            {'id': 'sp2', 'text': 'Try BM25 + salience decay on local RAG memory palace', 'tags': ['rag', 'memory'], 'status': 'inbox', 'createdAt': now_iso},
        ], ensure_ascii=False), encoding='utf-8')

        self.memory_file.write_text(json.dumps([
            {'id': 'm1', 'category': 'preference', 'text': 'Owner prefers concise bilingual logs.', 'pinned': True, 'createdAt': old_40d},
            {'id': 'm2', 'category': 'goal', 'text': 'Finish old temporary benchmark goal.', 'pinned': False, 'createdAt': old_40d},
        ], ensure_ascii=False), encoding='utf-8')

        self.palace = MemoryPalace(
            root=self.root,
            db_path=self.db_path,
            rooms_file=self.rooms_file,
            sparks_file=self.sparks_file,
            memory_file=self.memory_file,
        )

    def test_rebuild_from_git_files_is_idempotent(self) -> None:
        first = self.palace.sync(force=True)
        self.assertEqual(first['rooms'], 7)
        self.assertEqual(first['loci'], 9)  # 5 docs + 2 sparks + 2 memories
        # Delete SQLite DB and rebuild cleanly
        self.db_path.unlink()
        palace2 = MemoryPalace(
            root=self.root,
            db_path=self.db_path,
            rooms_file=self.rooms_file,
            sparks_file=self.sparks_file,
            memory_file=self.memory_file,
        )
        second = palace2.sync(force=True)
        self.assertEqual(second['rooms'], first['rooms'])
        self.assertEqual(second['loci'], first['loci'])
        self.assertEqual(second['corridors'], first['corridors'])

    def test_room_classifier_en_cjk_and_frontmatter(self) -> None:
        self.assertEqual(
            classify_room(DEFAULT_ROOMS, collection='notes', frontmatter={'room': 'physics-research'}, title='Cat LLM', body=''),
            'physics-research',
        )
        self.assertEqual(
            classify_room(DEFAULT_ROOMS, collection='notes', title='黑貓與貓咪日常', body=''),
            'cats-home',
        )
        self.assertEqual(
            classify_room(DEFAULT_ROOMS, collection='notes', title='本機語言模型推論實驗', body=''),
            'ai-llm',
        )

    def test_corridor_visibility_invariant_and_public_isolation(self) -> None:
        self.palace.sync(force=True)
        pub = self.palace.recall('secret unicorn roadmap llm rag', audience='public', limit=10)
        pub_text = json.dumps(pub, ensure_ascii=False)
        self.assertNotIn('UnicornTokenPrivate999', pub_text)
        self.assertNotIn('secret-roadmap', pub_text)
        self.assertNotIn('daily-life', pub_text)
        self.assertNotIn('sp1', pub_text)
        self.assertNotIn('m2', pub_text)
        self.assertTrue(all(loc['visibility'] == 'public' for loc in pub['loci']))
        self.assertTrue(all(cor['visibility'] == 'public' for cor in pub['corridors']))

        # Owner CAN see the private draft, sparks, and private corridor linking public <-> private
        own = self.palace.recall('secret unicorn roadmap llm', audience='owner', limit=10)
        own_ids = {loc['id'] for loc in own['loci']}
        self.assertIn('doc:src/content/notes/secret-roadmap.md', own_ids)
        priv_cors = [c for c in own['corridors'] if c['visibility'] == 'private']
        self.assertTrue(len(priv_cors) >= 1)

    def test_salience_access_bump_and_cross_room_rrf_fallback(self) -> None:
        vi = VaultIndex(self.db_path)
        vi.sync(self.root / 'src' / 'content', self.sparks_file)
        res = self.palace.recall(
            'HD163296 spiral arms disk',
            audience='public',
            current_path='/notes/cat-care/',
            limit=5,
            vault_index=vi,
        )
        ids = [loc['id'] for loc in res['loci']]
        self.assertIn('doc:src/content/notes/disk-sim.md', ids)

        # Access count bumped on recalled locus
        conn = self.palace._connect()
        try:
            row = conn.execute(
                'SELECT access_count, last_accessed_at FROM palace_loci WHERE id = ?',
                ('doc:src/content/notes/disk-sim.md',),
            ).fetchone()
            self.assertGreaterEqual(row['access_count'], 1)
            self.assertTrue(bool(row['last_accessed_at']))
        finally:
            conn.close()

    def test_sleep_consolidation_proposals_and_review(self) -> None:
        out = self.palace.build_consolidation_proposals()
        self.assertGreaterEqual(out['created'], 2)  # spark_cluster + stale_goal (+ maybe corridor_link)
        kinds = {p['kind'] for p in out['proposals']}
        self.assertIn('spark_cluster', kinds)
        self.assertIn('stale_goal', kinds)

        # Idempotent re-run does not duplicate pending proposals
        out2 = self.palace.build_consolidation_proposals()
        self.assertEqual(out2['created'], 0)

        target = out['proposals'][0]
        reviewed = self.palace.review_proposal(target['id'], 'dismissed')
        self.assertEqual(reviewed['status'], 'dismissed')
        remaining_ids = {p['id'] for p in self.palace.list_proposals('pending')}
        self.assertNotIn(target['id'], remaining_ids)

    def test_shelf_classification_and_explainable_four_stage_recall(self) -> None:
        from memory_palace import classify_shelf
        rooms_with_shelves = json.loads((Path(__file__).resolve().parent.parent / 'src' / 'data' / 'palace-rooms.json').read_text(encoding='utf-8'))
        self.rooms_file.write_text(json.dumps(rooms_with_shelves, ensure_ascii=False), encoding='utf-8')
        phys = next(r for r in rooms_with_shelves if r['id'] == 'physics-research')
        plat = next(r for r in rooms_with_shelves if r['id'] == 'platform-eng')
        self.assertEqual(classify_shelf(phys, title='Modeling the Disk Around HD 163296', tags=['alma']), 'disks-alma')
        self.assertEqual(classify_shelf(phys, title='BISTRO Workshop', tags=['yso']), 'yso-stars')
        self.assertEqual(classify_shelf(plat, frontmatter={'type': 'build-log'}, title='Anything'), 'build-logs')
        self.assertEqual(classify_shelf(plat, frontmatter={'shelf': 'linux-devtools'}, title='Override'), 'linux-devtools')

        self.palace.sync(force=True)
        res = self.palace.recall('secret unicorn roadmap llm rag', audience='public', limit=6, explain=True)
        self.assertIn('explanation', res)
        exp = res['explanation']
        for key in ('stageA', 'stageB', 'stageC', 'stageD'):
            self.assertIn(key, exp)
        self.assertEqual(exp['stageD']['audience'], 'public')
        self.assertGreaterEqual(len(exp['stageB']['scoredLoci']), 1, 'Stage B FTS must return scored loci for public queries!')
        self.assertGreaterEqual(len(exp['stageB']['shelfHits']), 1, 'Stage B must report matched Shelf hits!')
        blob = json.dumps(exp, ensure_ascii=False)
        self.assertNotIn('UnicornTokenPrivate999', blob)
        self.assertNotIn('secret-roadmap', blob)
        self.assertNotIn('daily-life', blob)


class MemoryPalaceServerPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'src' / 'content' / 'notes').mkdir(parents=True, exist_ok=True)
        (self.root / 'src' / 'data').mkdir(parents=True, exist_ok=True)
        (self.root / 'src' / 'content' / 'notes' / 'pub-note.md').write_text(
            '---\ntitle: Public Note\ndate: 2026-12-22\ntype: engineering\nsummary: Local LLM note.\ntags: [llm]\ndraft: false\n---\nPublic content.\n',
            encoding='utf-8',
        )
        (self.root / 'src' / 'content' / 'notes' / 'priv-note.md').write_text(
            '---\ntitle: Private Draft\ndate: 2026-12-22\ntype: diary\nsummary: SecretOwnerOnly.\ntags: [llm]\ndraft: true\n---\nPrivate secret.\n',
            encoding='utf-8',
        )
        self.palace = MemoryPalace(
            root=self.root,
            db_path=self.root / '.vault_index.sqlite',
            rooms_file=self.root / 'src' / 'data' / 'palace-rooms.json',
            sparks_file=self.root / 'src' / 'data' / 'sparks.json',
            memory_file=self.root / 'src' / 'data' / 'noir-memory.json',
        )
        self.palace.rooms_file.write_text(json.dumps(DEFAULT_ROOMS, ensure_ascii=False), encoding='utf-8')
        self.palace.sparks_file.write_text(json.dumps([
            {'id': 's1', 'text': 'LLM memory spark one', 'tags': ['llm'], 'status': 'inbox', 'createdAt': '2026-12-28T00:00:00Z'},
            {'id': 's2', 'text': 'LLM memory spark two', 'tags': ['llm'], 'status': 'inbox', 'createdAt': '2026-12-29T00:00:00Z'},
        ]), encoding='utf-8')
        self.palace.memory_file.write_text(json.dumps([]), encoding='utf-8')

    def test_capabilities_registered_for_correct_audience(self) -> None:
        self.assertIn('recall_palace', agent_policy.PUBLIC_CAPABILITIES)
        self.assertIn('recall_palace', agent_policy.OWNER_CAPABILITIES)
        self.assertNotIn('propose_locus', agent_policy.PUBLIC_CAPABILITIES)
        self.assertIn('propose_locus', agent_policy.OWNER_CAPABILITIES)

    def test_public_mcp_recall_palace_never_leaks_private(self) -> None:
        with patch.object(server, '_get_memory_palace', return_value=self.palace):
            res = server.handle_mcp_tool_call('recall_palace', {'query': 'SecretOwnerOnly llm'}, self.root)
            blob = json.dumps(res, ensure_ascii=False)
            self.assertNotIn('SecretOwnerOnly', blob)
            self.assertNotIn('priv-note', blob)

    def test_palace_endpoints_require_auth(self) -> None:
        for path, method in [
            ('/api/edit/palace', server.PortfolioHandler.do_GET),
            ('/api/edit/palace/rooms', server.PortfolioHandler.do_POST),
            ('/api/edit/palace/consolidate', server.PortfolioHandler.do_POST),
            ('/api/edit/palace/proposals/review', server.PortfolioHandler.do_POST),
        ]:
            handler = Mock(path=path)
            handler._require_auth.return_value = False
            method(handler)
            handler._send_json.assert_not_called()

    def test_palace_endpoints_authenticated_round_trip(self) -> None:
        with patch.object(server, '_get_memory_palace', return_value=self.palace), \
             patch.object(server, 'PALACE_ROOMS_FILE', self.palace.rooms_file), \
             patch.object(server, 'SPARKS_FILE', self.palace.sparks_file), \
             patch.object(server, 'NOIR_MEMORY_FILE', self.palace.memory_file), \
             patch.object(server, 'record_agent_audit'), \
             patch.object(server, '_get_vault_index', return_value=VaultIndex(self.root / '.vault_index.sqlite')):
            h_get = Mock(path='/api/edit/palace')
            h_get._require_auth.return_value = True
            server.PortfolioHandler.do_GET(h_get)
            self.assertEqual(h_get._send_json.call_args.args[0], 200)
            data = h_get._send_json.call_args.args[1]
            self.assertTrue(data['ok'])
            self.assertEqual(data['stats']['rooms'], 7)

            # Add a new room WITH shelves
            h_room = Mock(path='/api/edit/palace/rooms')
            h_room._require_auth.return_value = True
            h_room._read_json.return_value = {
                'id': 'audio-lab',
                'title': 'Audio & Speech Lab',
                'icon': '🎙',
                'color': '#06b6d4',
                'wing': 'public',
                'summary': 'Whisper STT and TTS experiments',
                'keywords': ['whisper', 'tts', 'stt'],
                'shelves': [
                    {'id': 'stt-bench', 'title': 'STT Benchmarks', 'keywords': ['whisper', 'stt']},
                    {'id': 'tts-voices', 'title': 'TTS Voices', 'keywords': ['tts', 'voice']},
                ],
            }
            server.PortfolioHandler.do_POST(h_room)
            self.assertEqual(h_room._send_json.call_args.args[0], 200)
            self.assertEqual(h_room._send_json.call_args.args[1]['stats']['rooms'], 8)
            saved_audio = next(r for r in json.loads(self.palace.rooms_file.read_text(encoding='utf-8')) if r['id'] == 'audio-lab')
            self.assertEqual(len(saved_audio['shelves']), 2)

            # Updating room metadata without passing shelves must preserve existing shelves
            h_room_upd = Mock(path='/api/edit/palace/rooms')
            h_room_upd._require_auth.return_value = True
            h_room_upd._read_json.return_value = {
                'id': 'audio-lab',
                'title': 'Audio & Speech Lab v2',
                'icon': '🎙',
                'color': '#06b6d4',
                'wing': 'public',
                'summary': 'Updated description',
                'keywords': ['whisper', 'tts', 'stt'],
            }
            server.PortfolioHandler.do_POST(h_room_upd)
            self.assertEqual(h_room_upd._send_json.call_args.args[0], 200)
            saved_audio_v2 = next(r for r in json.loads(self.palace.rooms_file.read_text(encoding='utf-8')) if r['id'] == 'audio-lab')
            self.assertEqual(saved_audio_v2['title'], 'Audio & Speech Lab v2')
            self.assertEqual([s['id'] for s in saved_audio_v2['shelves']], ['stt-bench', 'tts-voices'])
            conn = self.palace._connect()
            try:
                row = conn.execute('SELECT shelves_json FROM palace_rooms WHERE id = ?', ('audio-lab',)).fetchone()
                self.assertEqual([s['id'] for s in json.loads(row['shelves_json'])], ['stt-bench', 'tts-voices'])
            finally:
                conn.close()

            # Run consolidation
            h_con = Mock(path='/api/edit/palace/consolidate')
            h_con._require_auth.return_value = True
            h_con._read_json.return_value = {'useLlm': False}
            server.PortfolioHandler.do_POST(h_con)
            self.assertEqual(h_con._send_json.call_args.args[0], 200)
            proposals = h_con._send_json.call_args.args[1]['proposals']
            self.assertGreaterEqual(len(proposals), 1)

            # Approve proposal as memory
            pid = proposals[0]['id']
            h_rev = Mock(path='/api/edit/palace/proposals/review')
            h_rev._require_auth.return_value = True
            h_rev._read_json.return_value = {
                'id': pid,
                'action': 'approve',
                'targetKind': 'memory',
                'archiveSparks': True,
            }
            server.PortfolioHandler.do_POST(h_rev)
            self.assertEqual(h_rev._send_json.call_args.args[0], 200)
            mem_saved = json.loads(self.palace.memory_file.read_text(encoding='utf-8'))
            self.assertGreaterEqual(len(mem_saved), 1)

    def test_public_palace_trace_ignores_include_private_when_unauth(self) -> None:
        with patch.object(server, '_get_memory_palace', return_value=self.palace), \
             patch.object(server, '_get_vault_index', return_value=VaultIndex(self.root / '.vault_index.sqlite')), \
             patch.object(server, 'allow_request', return_value=True):
            h = Mock(path='/api/palace/trace')
            h._session_valid.return_value = False
            h._client_ip.return_value = '127.0.0.1'
            h._read_json.return_value = {'query': 'SecretOwnerOnly llm', 'includePrivate': True}
            server.PortfolioHandler.do_POST(h)
            self.assertEqual(h._send_json.call_args.args[0], 200)
            payload = h._send_json.call_args.args[1]
            self.assertTrue(payload['ok'])
            self.assertEqual(payload['explanation']['stageD']['audience'], 'public')
            exp_without_echo = {k: v for k, v in payload['explanation'].items() if k not in ('query', 'queryTerms')}
            blob = json.dumps({'loci': payload['loci'], 'corridors': payload['corridors'], 'contextText': payload['contextText'], 'exp': exp_without_echo}, ensure_ascii=False)
            self.assertNotIn('SecretOwnerOnly', blob)
            self.assertNotIn('priv-note', blob)
            self.assertNotIn('daily-life', blob)

    def test_reranker_defaults_masking_and_stage_c_reorder(self) -> None:
        defs = server.default_llm_settings()
        self.assertFalse(defs['rerankEnabled'])
        with tempfile.TemporaryDirectory() as td:
            sf = Path(td) / 'llm.json'
            with patch.object(server, 'LLM_SETTINGS_FILE', sf):
                saved = server.save_llm_settings({
                    'rerankEnabled': True,
                    'rerankBaseUrl': 'http://127.0.0.1:18082/v1',
                    'rerankModel': 'bge-reranker-v2-m3',
                    'rerankApiKey': 'sk-rerank-secret-123456',
                    'rerankTopN': 5,
                })
                masked = server.mask_llm_settings(saved)
                self.assertNotIn('rerankApiKey', masked)
                self.assertTrue(masked['hasRerankKey'])
                self.assertTrue(masked['rerankEnabled'])

        # Test Palace-RAG Stage C reordering & graceful fallback
        self.palace.sync(force=True)
        def fake_rr(q, docs, top_n):
            return {
                'ok': True,
                'model': 'bge-reranker-v2-m3',
                'latencyMs': 14,
                'results': [{'index': len(docs) - 1, 'score': 0.98}, {'index': 0, 'score': 0.42}],
            }
        res = self.palace.recall('llm', audience='public', limit=2, explain=True, reranker=fake_rr)
        self.assertTrue(res['explanation']['stageC']['rerank']['applied'])
        self.assertEqual(res['explanation']['stageC']['rerank']['model'], 'bge-reranker-v2-m3')
        self.assertTrue(res['trace']['reranked'])

        def failing_rr(q, docs, top_n):
            raise RuntimeError('reranker offline')
        fb = self.palace.recall('llm', audience='public', limit=2, explain=True, reranker=failing_rr)
        self.assertTrue(fb['explanation']['stageC']['rerank']['enabled'])
        self.assertFalse(fb['explanation']['stageC']['rerank']['applied'])

    def test_rerank_test_endpoint_requires_auth_and_runs_mock(self) -> None:
        h_unauth = Mock(path='/api/edit/rerank-test')
        h_unauth._require_auth.return_value = False
        server.PortfolioHandler.do_POST(h_unauth)
        h_unauth._send_json.assert_not_called()

        h = Mock(path='/api/edit/rerank-test')
        h._require_auth.return_value = True
        h._read_json.return_value = {
            'query': 'isolation',
            'documents': ['music notes', 'SQL visibility public'],
            'rerankBaseUrl': 'http://127.0.0.1:18082/v1',
        }
        with patch.object(server, 'call_reranker', return_value={'ok': True, 'model': 'bge', 'latencyMs': 9, 'results': [{'index': 1, 'score': 0.95}]}):
            server.PortfolioHandler.do_POST(h)
        self.assertEqual(h._send_json.call_args.args[0], 200)
        self.assertEqual(h._send_json.call_args.args[1]['ranked'][0]['index'], 1)

    def test_embeddings_defaults_dense_recall_and_flat_baseline_isolation(self) -> None:
        defs = server.default_llm_settings()
        self.assertFalse(defs['embeddingsEnabled'])
        with tempfile.TemporaryDirectory() as td:
            sf = Path(td) / 'llm.json'
            with patch.object(server, 'LLM_SETTINGS_FILE', sf):
                saved = server.save_llm_settings({
                    'embeddingsEnabled': True,
                    'embeddingsBaseUrl': 'http://127.0.0.1:18083/v1',
                    'embeddingsModel': 'bge-m3',
                    'embeddingsApiKey': 'sk-emb-secret-999999',
                })
                masked = server.mask_llm_settings(saved)
                self.assertNotIn('embeddingsApiKey', masked)
                self.assertTrue(masked['hasEmbeddingsKey'])

        # Fake deterministic 2D embedder pointing private note near query
        def fake_embed(texts):
            vecs = []
            for t in texts:
                tl = t.lower()
                if 'secretowneronly' in tl or 'private' in tl:
                    vecs.append([0.99, 0.05])
                elif 'public' in tl or 'llm' in tl:
                    vecs.append([0.85, 0.52])
                else:
                    vecs.append([0.1, 0.99])
            return {'ok': True, 'model': 'fake-emb', 'dims': 2, 'vectors': vecs, 'latencyMs': 4}

        sync_out = self.palace.sync_embeddings(fake_embed, audience='owner')
        self.assertTrue(sync_out['ok'])
        self.assertGreaterEqual(sync_out['indexed'], 2)

        res = self.palace.recall('SecretOwnerOnly private llm', audience='public', limit=4, explain=True, embedder=fake_embed)
        self.assertTrue(res['explanation']['stageC']['dense']['applied'])
        self.assertIn('flatBaseline', res['explanation'])
        blob = json.dumps({'loci': res['loci'], 'flat': res['explanation']['flatBaseline']}, ensure_ascii=False)
        self.assertNotIn('SecretOwnerOnly', blob)
        self.assertNotIn('priv-note', blob)

    def test_wave3_endpoints_auth_and_routing_gateway(self) -> None:
        for path in ('/api/edit/embeddings-test', '/api/edit/palace/embed-sync', '/api/edit/routing-test'):
            h = Mock(path=path)
            h._require_auth.return_value = False
            server.PortfolioHandler.do_POST(h)
            h._send_json.assert_not_called()

        base_cfg = {
            'baseUrl': 'http://primary:18080/v1',
            'model': 'strong-30b',
            'routingEnabled': False,
            'routingShadowMode': True,
            'routingFastBaseUrl': 'http://fast:18081/v1',
            'routingFastModel': 'fast-3b',
            'routingAllowPrivateFast': False,
        }
        # Disabled default
        self.assertEqual(server.decide_model_route('Hi', cfg=base_cfg)['reason'], 'routing-disabled')
        # Shadow mode logs fast decision but keeps primary effective
        shadow_cfg = {**base_cfg, 'routingEnabled': True, 'routingShadowMode': True}
        sd = server.decide_model_route('Where is Kuan-Hsien based?', audience='public', cfg=shadow_cfg)
        self.assertEqual(sd['decision'], 'fast')
        self.assertEqual(sd['effectiveRoute'], 'primary')
        # Owner private input pinned to primary when routingAllowPrivateFast=False
        priv = server.decide_model_route('Summarize my diary', audience='owner', cfg={**shadow_cfg, 'routingShadowMode': False})
        self.assertEqual(priv['decision'], 'strong')
        self.assertEqual(priv['reason'], 'private-input-pinned-to-primary')
        # Live fast route for short public lookup
        live = server.decide_model_route('Summarize his resume', audience='public', cfg={**shadow_cfg, 'routingShadowMode': False})
        self.assertEqual(live['effectiveRoute'], 'fast')
        self.assertEqual(live['targetModel'], 'fast-3b')


if __name__ == '__main__':
    unittest.main()
