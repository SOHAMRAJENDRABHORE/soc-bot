#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════
# Analysis Bot - Quick Start Script
# ═══════════════════════════════════════════════════════════════════════

set -e

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

echo "🛡️  Analysis Bot - Startup Script"
echo "═══════════════════════════════════════════════════════════════════"

# Check if .env exists
if [ ! -f ".env" ]; then
    echo "📋 Creating .env from .env.example..."
    cp .env.example .env
    echo "⚠️  Please edit .env with your Azure OpenAI credentials"
    echo "   nano .env"
    exit 1
fi

# Check for required environment variables
if [ -z "$AZURE_OPENAI_KEY" ] && ! grep -q "AZURE_OPENAI_KEY=" .env; then
    echo "❌ AZURE_OPENAI_KEY not configured in .env"
    exit 1
fi

echo "✅ Configuration found"

# Offer deployment options
echo ""
echo "Select deployment method:"
echo "1) Local (development)"
echo "2) Docker Compose (production)"
echo ""
read -p "Enter choice [1-2]: " choice

case $choice in
    1)
        echo ""
        echo "🚀 Starting local deployment..."
        
        # Create virtual environment if needed
        if [ ! -d "venv" ]; then
            echo "📦 Creating Python virtual environment..."
            python3.11 -m venv venv
        fi
        
        # Activate virtual environment
        source venv/bin/activate
        
        # Install dependencies
        echo "📥 Installing dependencies..."
        pip install -q -r requirements.txt
        
        # Create logs directory
        mkdir -p logs
        
        echo ""
        echo "═══════════════════════════════════════════════════════════════════"
        echo "✅ Setup complete!"
        echo ""
        echo "🔧 Configuration Tips:"
        echo "   - Edit .env with your endpoint connection details"
        echo "   - Import .env: source venv/bin/activate && export \$(cat .env)"
        echo ""
        echo "📊 Available commands:"
        echo "   API Server:    python main.py"
        echo "   Dashboard:     streamlit run frontend/pages/endpoint_analysis.py"
        echo "   CLI Scan:      python main.py cli --host {host} --os linux"
        echo ""
        echo "🌐 Access:"
        echo "   Dashboard: http://localhost:8501"
        echo "   API:       http://localhost:8000"
        echo "   Health:    http://localhost:8000/health"
        echo "═══════════════════════════════════════════════════════════════════"
        ;;
        
    2)
        echo ""
        echo "🐳 Starting Docker Compose deployment..."
        
        # Validate .env
        if ! grep -q "AZURE_OPENAI_ENDPOINT=" .env; then
            echo "❌ Please configure .env first"
            exit 1
        fi
        
        # Load .env
        export $(grep -v '^#' .env | xargs)
        
        echo "🔨 Building containers..."
        docker-compose build
        
        echo "🚀 Starting services..."
        docker-compose up -d
        
        # Wait for API to be ready
        echo "⏳ Waiting for API to be ready..."
        for i in {1..30}; do
            if curl -s http://localhost:8000/health > /dev/null 2>&1; then
                echo "✅ API is ready!"
                break
            fi
            echo "  Attempt $i/30..."
            sleep 1
        done
        
        echo ""
        echo "═══════════════════════════════════════════════════════════════════"
        echo "✅ Docker deployment started!"
        echo ""
        echo "📊 Access:"
        echo "   Dashboard: http://localhost:8501"
        echo "   API:       http://localhost:8000"
        echo "   Health:    http://localhost:8000/health"
        echo ""
        echo "📝 Commands:"
        echo "   View logs:  docker-compose logs -f"
        echo "   Stop:       docker-compose down"
        echo "   Restart:    docker-compose restart"
        echo "═══════════════════════════════════════════════════════════════════"
        ;;
        
    *)
        echo "❌ Invalid choice"
        exit 1
        ;;
esac
