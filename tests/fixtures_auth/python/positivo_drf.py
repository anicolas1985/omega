from rest_framework import permissions
from rest_framework.permissions import AllowAny
from rest_framework.views import APIView


class AbiertaView(APIView):
    # ruleid: omega-auth-python-drf-allowany
    permission_classes = [AllowAny]

    def get(self, request):
        return None


class AbiertaDosView(APIView):
    # ruleid: omega-auth-python-drf-allowany
    permission_classes = (permissions.AllowAny,)

    def get(self, request):
        return None
