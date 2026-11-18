import unittest
import numpy as np
from pair_system import models

class InputContracts(unittest.TestCase):
    def test_preprocessing_has_no_test_statistics(self):
        X=np.array([[1.,np.nan,4.],[3.,2.,4.]])
        y=np.array([[1.],[2.]]);m=np.ones_like(y,dtype=bool)
        pp=models.preprocessing(X,y,m)
        self.assertEqual(pp['impute'].tolist(),[2.,2.,4.])
        self.assertEqual(pp['keep'].tolist(),[True,False,False])
        old=pp['xm'].copy()
        xt,_=models.prepare(np.array([[1e6,np.nan,4.]]),np.ones((1,1)),pp)
        np.testing.assert_array_equal(old,pp['xm'])
        self.assertEqual(xt[0,0],10.)

    def test_masked_targets_do_not_change_fitted_head(self):
        X=np.arange(18,dtype=float).reshape(6,3)
        Y=np.c_[np.arange(1.,7.),np.zeros(6)]
        M=np.c_[np.ones(6,dtype=bool),np.zeros(6,dtype=bool)]
        a=models.predict(models.mlp_fit(X,Y,M),X)[:,0]
        Y[:,1]=99999
        b=models.predict(models.mlp_fit(X,Y,M),X)[:,0]
        np.testing.assert_array_equal(a,b)

if __name__=='__main__':unittest.main()
