from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import logging
import uvicorn
import asyncio
from contextlib import asynccontextmanager

from config import config
from .endpoints import router as api_router
from ..detection.engine import RealTimeDetectionEngine
from ..models.anomaly_detector import LSTMAutoencoder
from ..models.behavioral_analyzer import BehavioralAnalyzer
from ..detection.threat_scorer import ThreatScorer
from ..data.preprocessor import SecurityDataPreprocessor
from ..storage.redis_client import RedisClient
from ..utils.logger import setup_logging

# Global instances
detection_engine = None
redis_client = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifecycle."""
    # Startup
    await startup()
    yield
    # Shutdown
    await shutdown()

def create_app() -> FastAPI:
    """Create and configure FastAPI application."""
    
    # Setup logging
    setup_logging(
        log_level=config.logging.LEVEL,
        log_file=config.logging.FILE,
        enable_json=False
    )
    
    logger = logging.getLogger(__name__)
    
    app = FastAPI(
        title="AI Zero-Day Attack Detection API",
        description="Real-time zero-day attack detection using AI and machine learning",
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan
    )
    
    # Add CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.api.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    # Add exception handler
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        logger.error(f"Global exception handler: {exc}", exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"}
        )
    
    # Include routers
    app.include_router(api_router)
    
    # Root endpoint
    @app.get("/")
    async def root():
        return {
            "message": "AI Zero-Day Attack Detection System",
            "version": "1.0.0",
            "status": "operational",
            "docs": "/docs"
        }
    
    # Health check endpoint
    @app.get("/health")
    async def health():
        return {"status": "healthy"}
    
    logger.info("FastAPI application created successfully")
    return app

async def startup():
    """Initialize application components on startup."""
    global detection_engine, redis_client
    
    logger = logging.getLogger(__name__)
    logger.info("Starting up AI Zero-Day Detection System...")
    
    try:
        # Initialize Redis client
        redis_client = RedisClient(
            host=config.redis.HOST,
            port=config.redis.PORT,
            db=config.redis.DB,
            password=config.redis.PASSWORD,
            key_prefix=config.redis.KEY_PREFIX
        )
        await redis_client.connect()
        logger.info("Redis client initialized")
        
        # Load preprocessor
        preprocessor = SecurityDataPreprocessor(
            sequence_length=config.model.SEQUENCE_LENGTH
        )
        
        # Load anomaly detector
        anomaly_detector = LSTMAutoencoder(
            sequence_length=config.model.SEQUENCE_LENGTH,
            feature_dim=config.model.FEATURE_DIM,
            encoding_dim=config.model.ENCODING_DIM
        )
        
        try:
            anomaly_detector.load_model(config.model.MODEL_PATH)
            logger.info("Anomaly detector model loaded successfully")
        except FileNotFoundError:
            logger.warning("Anomaly detector model not found. System will need training.")
        except Exception as e:
            logger.error(f"Error loading anomaly detector: {e}")
        
        # Initialize behavioral analyzer
        behavioral_analyzer = BehavioralAnalyzer(
            contamination=0.1,
            window_size=100
        )
        
        # Initialize threat scorer
        threat_scorer = ThreatScorer()
        
        # Create detection engine
        detection_engine = RealTimeDetectionEngine(
            preprocessor=preprocessor,
            anomaly_detector=anomaly_detector,
            behavioral_analyzer=behavioral_analyzer,
            threat_scorer=threat_scorer,
            redis_client=redis_client
        )
        
        logger.info("Detection engine initialized successfully")
        logger.info("AI Zero-Day Detection System startup completed")
        
    except Exception as e:
        logger.error(f"Startup failed: {e}")
        raise

async def shutdown():
    """Cleanup application components on shutdown."""
    global detection_engine, redis_client
    
    logger = logging.getLogger(__name__)
    logger.info("Shutting down AI Zero-Day Detection System...")
    
    try:
        if detection_engine:
            detection_engine.shutdown()
            logger.info("Detection engine shutdown completed")
        
        if redis_client:
            await redis_client.disconnect()
            logger.info("Redis client disconnected")
        
        logger.info("Shutdown completed successfully")
        
    except Exception as e:
        logger.error(f"Shutdown error: {e}")

def run_server():
    """Run the FastAPI server."""
    app = create_app()
    
    uvicorn.run(
        app,
        host=config.api.HOST,
        port=config.api.PORT,
        log_level=config.logging.LEVEL.lower(),
        access_log=True
    )

if __name__ == "__main__":
    run_server()