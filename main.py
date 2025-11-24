from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr
from typing import Optional, List
from datetime import datetime, timedelta, date, time
import mysql.connector
from mysql.connector import Error
import bcrypt
import jwt
import os
from contextlib import contextmanager

# Configuration

app = FastAPI(title="Shuttle Booking API", version="1.0.0")

# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# JWT Configuration
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24 * 7  # 7 days

# Database Configuration
DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'user': os.getenv('DB_USER', 'root'),
    'password': os.getenv('DB_PASSWORD', ''),
    'database': os.getenv('DB_NAME', 'shuttle_booking')
}

security = HTTPBearer()

# Database Connection Manager

@contextmanager
def get_db_connection():
    connection = None
    try:
        connection = mysql.connector.connect(**DB_CONFIG)
        yield connection
    except Error as e:
        raise HTTPException(status_code=500, detail=f"Database error: {str(e)}")
    finally:
        if connection and connection.is_connected():
            connection.close()

# Pydantic Models

class UserRegister(BaseModel):
    full_name: str
    email: EmailStr
    phone: str
    password: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class UserUpdate(BaseModel):
    full_name: Optional[str] = None
    phone: Optional[str] = None
    profile_image: Optional[str] = None

class BookingCreate(BaseModel):
    schedule_id: int
    travel_date: date
    number_of_seats: int

class PasswordReset(BaseModel):
    email: EmailStr

# Helper Functions

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def decode_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    payload = decode_token(token)
    user_id = payload.get("user_id")
    if user_id is None:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")
    return user_id

def generate_booking_reference() -> str:
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    return f"BK-{timestamp}"

# API Endpoints

@app.get("/")
def read_root():
    return {
        "message": "Shuttle Booking API",
        "version": "1.0.0",
        "status": "running"
    }

# Authentication Endpoints

@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def register_user(user: UserRegister):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        # Check if email or phone already exists
        cursor.execute("SELECT * FROM users WHERE email = %s OR phone = %s", 
                      (user.email, user.phone))
        if cursor.fetchone():
            raise HTTPException(status_code=400, detail="Email or phone already registered")
        
        # Hash password and insert user
        hashed_pwd = hash_password(user.password)
        cursor.execute(
            "INSERT INTO users (full_name, email, phone, password_hash) VALUES (%s, %s, %s, %s)",
            (user.full_name, user.email, user.phone, hashed_pwd)
        )
        conn.commit()
        
        user_id = cursor.lastrowid
        token = create_access_token({"user_id": user_id})
        
        return {
            "status": "success",
            "message": "User registered successfully",
            "token": token,
            "user": {
                "user_id": user_id,
                "full_name": user.full_name,
                "email": user.email,
                "phone": user.phone
            }
        }

@app.post("/api/auth/login")
def login_user(user: UserLogin):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        cursor.execute("SELECT * FROM users WHERE email = %s", (user.email,))
        db_user = cursor.fetchone()
        
        if not db_user or not verify_password(user.password, db_user['password_hash']):
            raise HTTPException(status_code=401, detail="Invalid email or password")
        
        token = create_access_token({"user_id": db_user['user_id']})
        
        return {
            "status": "success",
            "message": "Login successful",
            "token": token,
            "user": {
                "user_id": db_user['user_id'],
                "full_name": db_user['full_name'],
                "email": db_user['email'],
                "phone": db_user['phone'],
                "profile_image": db_user.get('profile_image')
            }
        }

@app.get("/api/auth/me")
def get_current_user_info(user_id: int = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        cursor.execute("SELECT user_id, full_name, email, phone, profile_image FROM users WHERE user_id = %s", 
                      (user_id,))
        user = cursor.fetchone()
        
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        
        return {"status": "success", "user": user}

# User Profile Endpoints

@app.get("/api/users/profile")
def get_user_profile(user_id: int = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        cursor.execute("SELECT user_id, full_name, email, phone, profile_image, created_at FROM users WHERE user_id = %s", 
                      (user_id,))
        user = cursor.fetchone()
        
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        
        return {"status": "success", "profile": user}

@app.put("/api/users/profile")
def update_user_profile(update_data: UserUpdate, user_id: int = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        update_fields = []
        values = []
        
        if update_data.full_name:
            update_fields.append("full_name = %s")
            values.append(update_data.full_name)
        if update_data.phone:
            update_fields.append("phone = %s")
            values.append(update_data.phone)
        if update_data.profile_image:
            update_fields.append("profile_image = %s")
            values.append(update_data.profile_image)
        
        if not update_fields:
            raise HTTPException(status_code=400, detail="No fields to update")
        
        values.append(user_id)
        query = f"UPDATE users SET {', '.join(update_fields)} WHERE user_id = %s"
        cursor.execute(query, values)
        conn.commit()
        
        return {"status": "success", "message": "Profile updated successfully"}

# Shuttle & Route Endpoints

@app.get("/api/shuttles")
def get_shuttles():
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        cursor.execute("SELECT * FROM shuttles WHERE is_active = TRUE")
        shuttles = cursor.fetchall()
        
        return {"status": "success", "data": shuttles}

@app.get("/api/routes")
def get_routes(departure: Optional[str] = None, destination: Optional[str] = None):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        query = "SELECT * FROM routes WHERE is_active = TRUE"
        params = []
        
        if departure:
            query += " AND departure_location = %s"
            params.append(departure)
        if destination:
            query += " AND destination_location = %s"
            params.append(destination)
        
        cursor.execute(query, params if params else None)
        routes = cursor.fetchall()
        
        return {"status": "success", "data": routes}

@app.get("/api/schedules")
def get_schedules(route_id: Optional[int] = None, travel_date: Optional[date] = None):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        query = """
            SELECT 
                s.schedule_id,
                s.departure_time,
                s.arrival_time,
                s.available_days,
                sh.shuttle_id,
                sh.shuttle_name,
                sh.shuttle_number,
                sh.shuttle_type,
                sh.total_seats,
                r.route_id,
                r.departure_location,
                r.destination_location,
                r.distance_km,
                r.base_price
            FROM schedules s
            JOIN shuttles sh ON s.shuttle_id = sh.shuttle_id
            JOIN routes r ON s.route_id = r.route_id
            WHERE s.is_active = TRUE AND sh.is_active = TRUE AND r.is_active = TRUE
        """
        params = []
        
        if route_id:
            query += " AND s.route_id = %s"
            params.append(route_id)
        
        cursor.execute(query, params if params else None)
        schedules = cursor.fetchall()
        
        # Calculate how many seats are available for each schedule
        for schedule in schedules:
            if travel_date:
                cursor.execute("""
                    SELECT COALESCE(SUM(number_of_seats), 0) as booked_seats
                    FROM bookings
                    WHERE schedule_id = %s AND travel_date = %s AND booking_status != 'cancelled'
                """, (schedule['schedule_id'], travel_date))
                result = cursor.fetchone()
                booked_seats = result['booked_seats'] if result else 0
            else:
                booked_seats = 0
            
            schedule['available_seats'] = schedule['total_seats'] - booked_seats
            schedule['booked_seats'] = booked_seats
        
        return {"status": "success", "data": schedules}

@app.get("/api/schedules/{schedule_id}")
def get_schedule_detail(schedule_id: int):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        cursor.execute("""
            SELECT 
                s.schedule_id,
                s.departure_time,
                s.arrival_time,
                s.available_days,
                sh.shuttle_id,
                sh.shuttle_name,
                sh.shuttle_number,
                sh.shuttle_type,
                sh.total_seats,
                r.route_id,
                r.departure_location,
                r.destination_location,
                r.distance_km,
                r.base_price
            FROM schedules s
            JOIN shuttles sh ON s.shuttle_id = sh.shuttle_id
            JOIN routes r ON s.route_id = r.route_id
            WHERE s.schedule_id = %s
        """, (schedule_id,))
        
        schedule = cursor.fetchone()
        
        if not schedule:
            raise HTTPException(status_code=404, detail="Schedule not found")
        
        return {"status": "success", "data": schedule}

# Booking the Endpoints

@app.post("/api/bookings", status_code=status.HTTP_201_CREATED)
def create_booking(booking: BookingCreate, user_id: int = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        # Get the schedule details
        cursor.execute("""
            SELECT s.*, sh.total_seats, r.base_price, sh.shuttle_name, 
                   r.departure_location, r.destination_location
            FROM schedules s
            JOIN shuttles sh ON s.shuttle_id = sh.shuttle_id
            JOIN routes r ON s.route_id = r.route_id
            WHERE s.schedule_id = %s AND s.is_active = TRUE
        """, (booking.schedule_id,))
        
        schedule = cursor.fetchone()
        
        if not schedule:
            raise HTTPException(status_code=404, detail="Schedule not found")
        
        # Check the seat availability
        cursor.execute("""
            SELECT COALESCE(SUM(number_of_seats), 0) as booked_seats
            FROM bookings
            WHERE schedule_id = %s AND travel_date = %s AND booking_status != 'cancelled'
        """, (booking.schedule_id, booking.travel_date))
        
        result = cursor.fetchone()
        booked_seats = result['booked_seats'] if result else 0
        available_seats = schedule['total_seats'] - booked_seats
        
        if booking.number_of_seats > available_seats:
            raise HTTPException(status_code=400, detail=f"Only {available_seats} seats available")
        
        # Calculate the total price
        total_price = schedule['base_price'] * booking.number_of_seats
        booking_reference = generate_booking_reference()
        
        # Create booking
        cursor.execute("""
            INSERT INTO bookings (booking_reference, user_id, schedule_id, travel_date, 
                                 number_of_seats, total_price, booking_status, payment_status)
            VALUES (%s, %s, %s, %s, %s, %s, 'confirmed', 'pending')
        """, (booking_reference, user_id, booking.schedule_id, booking.travel_date, 
              booking.number_of_seats, total_price))
        
        conn.commit()
        booking_id = cursor.lastrowid
        
        return {
            "status": "success",
            "message": "Booking created successfully",
            "booking": {
                "booking_id": booking_id,
                "booking_reference": booking_reference,
                "schedule_id": booking.schedule_id,
                "travel_date": str(booking.travel_date),
                "number_of_seats": booking.number_of_seats,
                "total_price": float(total_price),
                "booking_status": "confirmed",
                "payment_status": "pending",
                "shuttle_name": schedule['shuttle_name'],
                "departure_location": schedule['departure_location'],
                "destination_location": schedule['destination_location'],
                "departure_time": str(schedule['departure_time'])
            }
        }

@app.get("/api/bookings")
def get_user_bookings(user_id: int = Depends(get_current_user), 
                      status_filter: Optional[str] = None):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        query = """
            SELECT 
                b.booking_id,
                b.booking_reference,
                b.travel_date,
                b.number_of_seats,
                b.total_price,
                b.booking_status,
                b.payment_status,
                b.created_at,
                s.departure_time,
                s.arrival_time,
                sh.shuttle_name,
                sh.shuttle_number,
                r.departure_location,
                r.destination_location
            FROM bookings b
            JOIN schedules s ON b.schedule_id = s.schedule_id
            JOIN shuttles sh ON s.shuttle_id = sh.shuttle_id
            JOIN routes r ON s.route_id = r.route_id
            WHERE b.user_id = %s
        """
        params = [user_id]
        
        if status_filter:
            query += " AND b.booking_status = %s"
            params.append(status_filter)
        
        query += " ORDER BY b.created_at DESC"
        
        cursor.execute(query, params)
        bookings = cursor.fetchall()
        
        return {"status": "success", "data": bookings}

@app.get("/api/bookings/{booking_id}")
def get_booking_detail(booking_id: int, user_id: int = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        cursor.execute("""
            SELECT 
                b.*,
                s.departure_time,
                s.arrival_time,
                sh.shuttle_name,
                sh.shuttle_number,
                sh.shuttle_type,
                r.departure_location,
                r.destination_location,
                r.distance_km
            FROM bookings b
            JOIN schedules s ON b.schedule_id = s.schedule_id
            JOIN shuttles sh ON s.shuttle_id = sh.shuttle_id
            JOIN routes r ON s.route_id = r.route_id
            WHERE b.booking_id = %s AND b.user_id = %s
        """, (booking_id, user_id))
        
        booking = cursor.fetchone()
        
        if not booking:
            raise HTTPException(status_code=404, detail="Booking not found")
        
        return {"status": "success", "data": booking}

@app.put("/api/bookings/{booking_id}/cancel")
def cancel_booking(booking_id: int, user_id: int = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        
        # Check if booking exists and if it belongs to the user
        cursor.execute("SELECT * FROM bookings WHERE booking_id = %s AND user_id = %s", 
                      (booking_id, user_id))
        booking = cursor.fetchone()
        
        if not booking:
            raise HTTPException(status_code=404, detail="Booking not found")
        
        if booking['booking_status'] == 'cancelled':
            raise HTTPException(status_code=400, detail="Booking already cancelled")
        
        if booking['booking_status'] == 'completed':
            raise HTTPException(status_code=400, detail="Cannot cancel completed booking")
        
        # Cancel the booking
        cursor.execute("""
            UPDATE bookings 
            SET booking_status = 'cancelled' 
            WHERE booking_id = %s
        """, (booking_id,))
        
        conn.commit()
        
        return {
            "status": "success",
            "message": "Booking cancelled successfully"
        }

# Run Application

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)