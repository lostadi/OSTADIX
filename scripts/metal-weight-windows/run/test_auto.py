import itertools
import unittest
from auto_study import orders, profile
from report_auto import interval_pair
from verify_auto import decision_check, plan_check
import hashlib,json

class TestAutomaticRetention(unittest.TestCase):
    def test_weights_not_menu(self):
        def record(a,b,c):
            return {'steps':[{'sync_s':0},{'read_ns':a,'sec':b/1e9,'sync_s':c/1e9}],
                    'samples':[dict(ram=100,free=21,external=55)], 'before':dict(ram=100)}
        d=record(80,100,1)
        l=record(40,62,3)
        q=dict(size=65536,times_ns=[1,1,100])
        p=profile(d,l,q,'x')
        self.assertEqual(p,dict(layout_sha256='x',deadline_ns=62,cold_read_ns=80,
            hot_probe_ns=1,hot_probe_bytes=65536,nonread_ns=20,release_ns=2,
            ram_bytes=100,non_model_bytes=24))
        l['keep_bytes']=1024
        self.assertEqual(profile(d,l,q,'x'),p)
    def test_balanced(self):
        self.assertEqual(set(orders),set(itertools.permutations(('direct','legacy','auto'))))
        for x,y in zip(orders[::2],orders[1::2]):self.assertEqual(x,y[::-1])
    def test_ratio_bounds(self):
        v=interval_pair([10,25,20,40,20,30],[20,23,40,40,20,20],True)
        self.assertLess(v['estimate'],1)
        self.assertGreater(v['upper95'],1)
        self.assertAlmostEqual(v['estimate'],(0.5*25/23*0.5*1.5)**(1/6))
        self.assertEqual(interval_pair([11]*6,[20]*6,False)['lower95'],9)
    def test_zero_and_nonzero(self):
        g=[(3,0,0,65536)]
        self.assertEqual(plan_check(g,[(*g[0],65536)],0),(65536,(1,1,65536)))
        self.assertEqual(plan_check(g,[(*g[0],0)],65536),(65536,(0,0,0)))
        with self.assertRaises(ValueError): plan_check(g,[(*g[0],65536)],16384)
    def test_single_page_witness(self):
        t=dict(shard_bytes=[65536],page_bytes=16384,group_bytes=65536,fenced_reads=True,
               immutable_mapping=True,complete_reads=True,reads=[[[0,0,65536]]])
        digest=hashlib.sha256(json.dumps(list(t.values()),separators=(',',':')).encode()).hexdigest()
        d=dict(layout_sha256=digest,has_successor=True,covered_bytes=65536,keep_bytes=32768,
               eligible_bytes=32768,largest_window_bytes=65536,cold_pass_ns=100,
               hot_pass_ns=40,deadline_ns=74,predicted_next_ns=70,one_page_less_ns=85)
        g=[(0,0,0,65536)]
        decision_check(t,g,d,True,None)
        with self.assertRaises(ValueError): decision_check(t,g,dict(d,one_page_less_ns=74),True,None)
        with self.assertRaises(ValueError): decision_check(t,g,d,False,None)

if __name__=='__main__':unittest.main()
