from django.urls import path
from .django_views import create_payment

urlpatterns = [
    path("pay/", create_payment),
]
