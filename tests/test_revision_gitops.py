import unittest
from unittest.mock import patch

from omega import revision_gitops


class RevisionGitops(unittest.TestCase):
    @patch("omega.revision_gitops.Kubernetes")
    def test_revision_y_estado(self, kube):
        kube.return_value.request.return_value = {"status": {"sync": {"revision": "a" * 40, "status": "Synced"}, "health": {"status": "Progressing"}}}
        with patch.object(revision_gitops.config, "ENTORNO", "desa"):
            self.assertEqual(revision_gitops.revision(), {"revision": "a" * 40, "sync": "Synced", "health": "Progressing"})
        kube.return_value.request.assert_called_once_with("GET", "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/omega-desa", timeout=2)

    @patch("omega.revision_gitops.Kubernetes", side_effect=OSError)
    def test_sin_argo(self, _):
        self.assertIsNone(revision_gitops.revision())
