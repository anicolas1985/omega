from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView


class CerradaView(APIView):
    # ok: omega-auth-python-drf-allowany
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return None


class SinPermisosView(APIView):
    # ok: omega-auth-python-drf-allowany
    def get(self, request):
        return None
