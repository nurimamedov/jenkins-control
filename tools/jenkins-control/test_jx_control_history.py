"""History must preserve absent/unknown stages and in-progress build state."""
import copy
import unittest

import test_jx_control_observation as fixture


class HistoryTest(unittest.TestCase):
    invoke = fixture.ObservationTest.invoke
    recorded = fixture.ObservationTest.recorded

    def setUp(self):
        fixture.ObservationTest.setUp(self)
        self.data['responses']['status:']['value'] = [fixture.build(42), dict(fixture.build(41), result='SUCCESS')]
        self.data['responses']['stages:41'] = {'value': [{'id': '9', 'name': 'Test', 'path': 'Branch/Test',
            'type': 'STAGE', 'status': 'SUCCESS', 'durationMillis': 30}]}

    def test_different_graphs_have_explicit_absence_not_skipped(self):
        code, value, text = self.invoke(['history', fixture.JOB, '--build-limit', '2'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['schema'], 'jx://schemas/v1/history-result')
        self.assertEqual(value['data']['summary']['graphVariantCount'], 2)
        rows = [r for r in value['data']['items'] if r['kind'] == 'stage']
        absent = next(r for r in rows if r['build'] == 42 and r['path'] == 'Branch/Test')
        self.assertEqual(absent['availability'], 'absent')
        self.assertIsNone(absent['status']); self.assertIsNone(absent['durationMillis'])
        self.assertFalse(value['data']['complete'])

    def test_missing_graph_is_unavailable_not_absent(self):
        self.data['responses']['stages:41'] = {'exit': 1, 'stderr': 'private stage diagnostics'}
        code, value, text = self.invoke(['history', fixture.JOB, '--build-limit', '2'])
        self.assertEqual(code, 0, text)
        rows = [r for r in value['data']['items'] if r['kind'] == 'stage' and r['build'] == 41]
        self.assertTrue(rows)
        self.assertTrue(all(r['availability'] == 'unavailable' and r['status'] is None for r in rows))
        self.assertNotIn('private stage diagnostics', text)
        self.assertEqual(value['data']['summary']['missingGraphCount'], 1)

    def test_partial_graph_keeps_observed_stages_and_marks_other_cells_unavailable(self):
        self.data['responses']['stages:41']['value'][0]['graphIncomplete'] = True
        code, value, text = self.invoke(['history', fixture.JOB, '--build-limit', '2'])
        self.assertEqual(code, 0, text)
        rows = value['data']['items']
        build = next(r for r in rows if r['kind'] == 'build' and r['number'] == 41)
        self.assertEqual((build['stageState'], build['stageError'], build['stageCount']),
                         ('partial', 'incomplete_stage_graph', 1))
        cells = {r['name']: r['availability'] for r in rows if r['kind'] == 'stage' and r['build'] == 41}
        self.assertEqual(cells, {'Test': 'present', 'Compile': 'unavailable'})

    def test_finished_build_without_retained_stage_data_has_explicit_reason(self):
        self.data['responses']['stages:41'] = {'exit': 1, 'stderr':
            'Error: no stages found — pipeline graph view or blue ocean plugin required'}
        code, value, text = self.invoke(['history', fixture.JOB, '--build-limit', '2'])
        self.assertEqual(code, 0, text)
        rows = value['data']['items']
        build = next(r for r in rows if r['kind'] == 'build' and r['number'] == 41)
        self.assertEqual((build['stageState'], build['stageError']), ('missing', 'backend_no_data'))
        cells = [r['availability'] for r in rows if r['kind'] == 'stage' and r['build'] == 41]
        self.assertEqual(cells, ['unavailable'])

    def test_node_id_changes_do_not_change_structure_fingerprint(self):
        row = self.data['responses']['stages:42']['value'][0]
        self.data['responses']['stages:41']['value'] = [dict(row, id='999', status='SUCCESS')]
        code, value, text = self.invoke(['history', fixture.JOB, '--build-limit', '2'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['summary']['graphVariantCount'], 1)

    def test_building_success_remains_building(self):
        self.data['responses']['status:']['value'][0].update(result='SUCCESS', building=True)
        code, value, text = self.invoke(['history', fixture.JOB, '--build-limit', '2'])
        self.assertEqual(code, 0, text)
        row = next(r for r in value['data']['items'] if r['kind'] == 'build' and r['number'] == 42)
        self.assertTrue(row['building']); self.assertEqual(row['result'], 'SUCCESS')

    def test_ambiguous_graph_does_not_choose_a_duplicate_path(self):
        row = self.data['responses']['stages:42']['value'][0]
        self.data['responses']['stages:42']['value'].append(dict(row, id='18'))
        code, value, text = self.invoke(['history', fixture.JOB, '--build-limit', '2'])
        self.assertEqual(code, 0, text)
        row = next(r for r in value['data']['items'] if r['kind'] == 'build' and r['number'] == 42)
        self.assertEqual(row['stageState'], 'ambiguous')

    def test_pages_reuse_original_build_and_stage_snapshots(self):
        args = ['history', fixture.JOB, '--build-limit', '2', '--limit', '1']
        code, value, text = self.invoke(args)
        self.assertEqual(code, 0, text)
        calls = self.recorded(); seen = len(value['data']['items'])
        while value['limits']['nextCursor']:
            code, value, text = self.invoke(args + ['--cursor', value['limits']['nextCursor']])
            self.assertEqual(code, 0, text); seen += len(value['data']['items'])
        self.assertEqual(seen, 6)
        self.assertEqual(self.recorded(), calls)

    def test_wrong_job_in_history_is_rejected_before_stage_reads(self):
        self.data['responses']['status:']['value'][0]['url'] = fixture.ORIGIN + '/job/BETA/job/other/42/'
        code, value, text = self.invoke(['history', fixture.JOB, '--build-limit', '2'])
        self.assertEqual(value['error']['code'], 'backend_invalid_response', text)
        self.assertFalse(any(r[0] == 'stages' for r in self.recorded()))

    def test_window_limits_and_numbered_target_fail_before_backend(self):
        for args in (['--build-limit','21'],['--build-limit','0'],['42']):
            code, value, text = self.invoke(['history', fixture.JOB] + args)
            self.assertEqual(code, 2, text)
        self.assertEqual(self.recorded(), [])

    def test_text_history_labels_build_and_absent_cells(self):
        import io,json
        from jx_control import cli
        self.fixture.write_text(json.dumps(self.data))
        out,err=io.StringIO(),io.StringIO()
        code=cli.main(['--text','history',fixture.JOB,'--build-limit','2'],environ=self.environ,stdout=out,stderr=err)
        self.assertEqual(code,0,err.getvalue())
        self.assertIn('#42  absent  Branch/Test',out.getvalue())
        self.assertNotIn('Nonems',out.getvalue())

    def test_matrix_cap_reports_omitted_columns_without_fabricating_cells(self):
        self.data['responses']['status:']['value'] = [fixture.build(n) for n in range(42,22,-1)]
        stages=[{'id':str(i),'name':'S'+str(i),'path':'Branch/S'+str(i),'type':'STAGE','status':'SUCCESS','durationMillis':1} for i in range(101)]
        for n in range(42,22,-1):self.data['responses']['stages:'+str(n)]={'value':stages}
        args=['history',fixture.JOB,'--build-limit','20','--limit','1000']
        code,value,text=self.invoke(args)
        self.assertEqual(code,0,text)
        self.assertEqual(value['data']['summary']['matrixOmittedCells'],20)
        cells=[]
        while True:
            cells.extend(r for r in value['data']['items'] if r['kind']=='stage')
            if not value['limits']['nextCursor']:break
            code,value,text=self.invoke(args+['--cursor',value['limits']['nextCursor']]);self.assertEqual(code,0,text)
        self.assertEqual(len(cells),2000)
        self.assertTrue(all(r['availability']=='present' for r in cells))

    def test_result_validator_rejects_boolean_target_build_on_a_cell_page(self):
        from jx_control import protocol
        self.data['responses']['status:']['value']=[fixture.build(2),fixture.build(1)]
        stage=self.data['responses']['stages:42']['value']
        self.data['responses']['stages:2']={'value':stage};self.data['responses']['stages:1']={'value':stage}
        args=['history',fixture.JOB,'--build-limit','2','--limit','1']
        code,value,text=self.invoke(args)
        while not (value['data']['items'][0]['kind']=='stage' and value['data']['items'][0]['build']==1):
            code,value,text=self.invoke(args+['--cursor',value['limits']['nextCursor']])
            self.assertEqual(code,0,text)
        value['target']['builds']=[2,True]
        with self.assertRaises(ValueError):protocol.validate_envelope(value)
