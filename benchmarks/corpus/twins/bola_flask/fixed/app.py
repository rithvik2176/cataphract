from flask import Flask
from flask_login import current_user, login_required

from models import Order

app = Flask(__name__)


@app.route("/orders/<int:order_id>")
@login_required
def get_order(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()
    return {"id": order.id, "total": order.total}


@app.route("/orders")
@login_required
def list_orders():
    return {"orders": [o.id for o in Order.query.filter_by(user_id=current_user.id)]}
