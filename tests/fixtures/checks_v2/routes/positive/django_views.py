import stripe


def create_payment(request):
    if request.method == "POST":
        return stripe.PaymentIntent.create(amount=1000, currency="usd")
    return None
