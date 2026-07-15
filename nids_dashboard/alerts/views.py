from django.shortcuts import render
from .models import Alert  # assuming your model is named Alert

def alert_list(request):
    alerts = Alert.objects.all().order_by('-timestamp')  # or any relevant field
    return render(request, 'alerts.html', {'alerts': alerts})

