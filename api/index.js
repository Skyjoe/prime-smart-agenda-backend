import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import jwt from 'jsonwebtoken';
import { createClient } from '@supabase/supabase-js';

const app = express();

// Middleware de segurança
app.use(helmet({
  crossOriginEmbedderPolicy: false,
  contentSecurityPolicy: false
}));

app.use(cors({
  origin: [
    'http://localhost:5173',
    'http://127.0.0.1:5173',
    'https://prime-smart-agenda.vercel.app',
    process.env.FRONTEND_URL
  ].filter(Boolean),
  credentials: true
}));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: 'Muitas tentativas. Tente novamente mais tarde.',
  standardHeaders: true,
  legacyHeaders: false
});

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Inicializar Supabase
let supabase;
try {
  if (!process.env.SUPABASE_URL || !process.env.SUPABASE_ANON_KEY) {
    throw new Error('Variáveis de ambiente do Supabase não configuradas');
  }
  
  supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_ANON_KEY
  );
  
  console.log('✅ Supabase conectado');
} catch (error) {
  console.error('❌ Erro ao conectar Supabase:', error.message);
}

// Middleware de autenticação
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  
  if (!auth?.startsWith('Bearer ')) {
    return res.status(401).json({ 
      error: 'Token de autorização não fornecido' 
    });
  }

  try {
    const token = auth.split(' ')[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.licenseId = decoded.licenseId;
    req.userId = decoded.userId;
    next();
  } catch (error) {
    console.error('Erro na autenticação:', error.message);
    res.status(401).json({ 
      error: 'Token inválido ou expirado' 
    });
  }
}

// Root endpoint
app.get('/', (req, res) => {
  res.json({
    name: 'Prime Smart Agenda Backend API',
    version: '1.0.0',
    status: 'online',
    endpoints: {
      login: 'POST /api/login',
      verify: 'GET /api/verify',
      stats: 'GET /api/stats',
      health: 'GET /api/health'
    }
  });
});

// Health check
app.get('/api/health', (req, res) => {
  const health = {
    status: 'OK',
    timestamp: new Date().toISOString(),
    env: {
      supabaseUrl: !!process.env.SUPABASE_URL,
      supabaseKey: !!process.env.SUPABASE_ANON_KEY,
      jwtSecret: !!process.env.JWT_SECRET
    }
  };
  
  res.json(health);
});

// Login endpoint
app.post('/api/login', limiter, async (req, res) => {
  try {
    const { license } = req.body;

    if (!license) {
      return res.status(400).json({ 
        error: 'Chave de licença é obrigatória' 
      });
    }

    if (!supabase) {
      return res.status(500).json({ 
        error: 'Erro de configuração do servidor' 
      });
    }

    console.log('🔑 Tentativa de login com licença:', license);

    // Validar licença
    const { data, error } = await supabase.rpc('validate_license', {
      key_input: license
    });

    if (error) {
      console.error('❌ Erro na validação:', error);
      return res.status(500).json({ 
        error: 'Erro ao validar licença',
        details: error.message 
      });
    }

    if (!data || data.length === 0) {
      return res.status(401).json({ 
        error: 'Chave de licença inválida ou expirada' 
      });
    }

    const licenseData = data[0];
    
    if (!licenseData.is_valid) {
      return res.status(401).json({ 
        error: 'Chave de licença inválida ou expirada' 
      });
    }

    // Buscar dados completos
    const { data: fullLicense, error: fetchError } = await supabase
      .from('licenses')
      .select('*')
      .eq('id', licenseData.id)
      .single();

    if (fetchError || !fullLicense) {
      console.error('❌ Erro ao buscar licença:', fetchError);
      return res.status(500).json({ 
        error: 'Erro ao recuperar dados da licença' 
      });
    }

    console.log('✅ Licença válida:', fullLicense.salon_name);

    // Gerar JWT
    const token = jwt.sign(
      {
        licenseId: fullLicense.id,
        userId: fullLicense.owner_email,
        salonName: fullLicense.salon_name,
        exp: licenseData.expires_at 
          ? Math.floor(new Date(licenseData.expires_at).getTime() / 1000)
          : Math.floor(Date.now() / 1000) + (60 * 60 * 24) // 24 horas
      },
      process.env.JWT_SECRET
    );

    res.json({
      token,
      license: {
        id: fullLicense.id,
        salon_name: fullLicense.salon_name,
        owner_email: fullLicense.owner_email,
        expiration_date: fullLicense.expiration_date
      }
    });

  } catch (error) {
    console.error('❌ Erro no login:', error);
    res.status(500).json({ 
      error: 'Erro interno do servidor',
      message: error.message 
    });
  }
});

// Verify token
app.get('/api/verify', authMiddleware, async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({ 
        error: 'Erro de configuração do servidor' 
      });
    }

    const { data: license, error } = await supabase
      .from('licenses')
      .select('*')
      .eq('id', req.licenseId)
      .single();

    if (error || !license) {
      return res.status(401).json({ 
        error: 'Licença não encontrada' 
      });
    }

    res.json({
      valid: true,
      license: {
        id: license.id,
        salon_name: license.salon_name,
        owner_email: license.owner_email,
        expiration_date: license.expiration_date
      }
    });
  } catch (error) {
    console.error('❌ Erro na verificação:', error);
    res.status(500).json({ 
      error: 'Erro interno do servidor' 
    });
  }
});

// Stats endpoint
app.get('/api/stats', authMiddleware, async (req, res) => {
  try {
    res.json({
      licenseId: req.licenseId,
      timestamp: new Date().toISOString(),
      message: 'Endpoint protegido funcionando'
    });
  } catch (error) {
    console.error('❌ Erro nas estatísticas:', error);
    res.status(500).json({ 
      error: 'Erro interno do servidor' 
    });
  }
});

// Favicon handler
app.get('/favicon.ico', (req, res) => {
  res.status(204).end();
});

// Error handler
app.use((error, req, res, next) => {
  console.error('❌ Erro não tratado:', error);
  res.status(500).json({ 
    error: 'Erro interno do servidor',
    message: process.env.NODE_ENV === 'development' ? error.message : undefined
  });
});

// 404 handler
app.use('*', (req, res) => {
  res.status(404).json({ 
    error: 'Rota não encontrada',
    path: req.originalUrl 
  });
});

// Export para Vercel (serverless)
export default app;