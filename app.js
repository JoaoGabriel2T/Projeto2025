// =======================================================
// === 1. IMPORTS E CONFIGURAÇÃO INICIAL ===
// =======================================================
require('dotenv').config(); // Carrega o arquivo .env
const express = require('express');
const { body, validationResult } = require('express-validator');
const cors = require('cors');
const multer = require('multer'); 
const path = require('path');
const fs = require('fs');
const mongoose = require('mongoose'); // NOVO: Mongoose
const bcrypt = require('bcrypt');       // NOVO: Bcrypt
const jwt = require('jsonwebtoken');    // NOVO: JWT

const app = express();
const port = 3000; 

// ------------------------------------------------------------------
// CONEXÃO COM O MONGODB
// ------------------------------------------------------------------
const mongoURI = process.env.MONGO_URI;

mongoose.connect(mongoURI)
    .then(() => {
        console.log('✅ Conexão com MongoDB estabelecida com sucesso!');
        seedDB(); // Inicia a semeadura após a conexão
        app.listen(port, () => {
            console.log(`🚀 Servidor Express rodando em http://localhost:${port}`);
        });
    })
    .catch(err => {
        console.error('❌ Erro ao conectar com MongoDB:', err.message);
        process.exit(1); // Sai do processo em caso de erro crítico
    });

// ------------------------------------------------------------------
// SCHEMAS E MODELOS (Mongoose)
// ------------------------------------------------------------------

// Schema do Usuário
const UserSchema = new mongoose.Schema({
    nome: { type: String, required: true },
    email: { type: String, required: true, unique: true },
    senha: { type: String, required: true },
    role: { type: String, enum: ['admin', 'professor', 'aluno'], default: 'aluno' }
});

// NOVO: Hook para criptografar a senha ANTES de salvar no DB
UserSchema.pre('save', async function(next) {
    if (!this.isModified('senha')) {
        return next();
    }
    const salt = await bcrypt.genSalt(10);
    this.senha = await bcrypt.hash(this.senha, salt);
    next();
});

// Método para comparar a senha (usado no login)
UserSchema.methods.matchPassword = async function(enteredPassword) {
    return await bcrypt.compare(enteredPassword, this.senha);
};

const User = mongoose.model('User', UserSchema);

// Schema do Curso
const CourseSchema = new mongoose.Schema({
    titulo: { type: String, required: true },
    descricao: { type: String, required: true },
    instrutor_id: { type: Number, default: 0 },
    preco: { type: Number, default: 0 },
    data_publicacao: { type: Date, default: Date.now },
    imagem: { type: String }
});
const Course = mongoose.model('Course', CourseSchema);


// ------------------------------------------------------------------
// SEMEADURA (Seeding) de Dados Iniciais
// ------------------------------------------------------------------
const initialUsers = [
    { nome: "Admin Master", email: "admin@escola.com", senha: "123", role: "admin" },
    { nome: "Professor Padrão", email: "professor@escola.com", senha: "123", role: "professor" },
    { nome: "Aluno Teste", email: "aluno@escola.com", senha: "123", role: "aluno" },
];

async function seedDB() {
    try {
        const userCount = await User.countDocuments();
        if (userCount === 0) {
            console.log("Inserindo usuários iniciais...");
            // Usamos User.create para que o hook .pre('save') do bcrypt seja executado!
            await User.create(initialUsers);
            console.log("Usuários iniciais inseridos com sucesso.");
        }
        
        const courseCount = await Course.countDocuments();
        if (courseCount === 0) {
             console.log("Inserindo cursos iniciais...");
             const initialCourses = [
                { titulo: "Curso de JavaScript Avançado", descricao: "Aprenda a criar aplicações robustas com JavaScript moderno.", instrutor_id: 1, preco: 99.90, data_publicacao: "2024-01-15", imagem: "https://images.unsplash.com/photo-1542831371-29b0f74f9d13?ixlib=rb-1.2.1&auto=format&fit=crop&w=400&q=80" },
                { titulo: "Gestão de Negócios", descricao: "Conheça os fundamentos da administração e aprenda a gerir empresas de sucesso.", instrutor_id: 2, preco: 79.90, data_publicacao: "2024-02-20", imagem: "https://images.unsplash.com/photo-1513258496099-48168024aec0?auto=format&fit=crop&w=400&q=80" }
             ];
             await Course.insertMany(initialCourses);
             console.log("Cursos iniciais inseridos com sucesso.");
        }

    } catch (error) {
        console.error("Erro na semeadura do DB:", error);
    }
}


// ------------------------------------------------------------------
// MULTER E MIDDLEWARES GERAIS
// ------------------------------------------------------------------
const storage = multer.diskStorage({
    destination: './uploads/',
    filename: function(req, file, cb){
        cb(null, Date.now() + path.extname(file.originalname)); 
    }
});
const upload = multer({ storage: storage });

app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads'));


// ------------------------------------------------------------------
// FUNÇÕES DE SEGURANÇA (JWT)
// ------------------------------------------------------------------

// GERAÇÃO DO TOKEN (Usado na rota /login)
const generateToken = (id, role) => {
    return jwt.sign({ id, role }, process.env.JWT_SECRET, {
        expiresIn: '1d', // Token expira em 1 dia
    });
};

// MIDDLEWARE: Proteção JWT (Verifica se o usuário está logado)
const protectRoute = (req, res, next) => {
    let token;

    if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
        try {
            // 1. Pega o token do cabeçalho (ex: "Bearer <token>")
            token = req.headers.authorization.split(' ')[1];

            // 2. Verifica o token
            const decoded = jwt.verify(token, process.env.JWT_SECRET);
            
            // 3. Adiciona as informações do usuário (ID, Role) ao objeto req
            req.user = decoded; 
            next();
        } catch (error) {
            console.error(error);
            return res.status(401).json({ message: 'Não autorizado, token falhou.' });
        }
    }

    if (!token) {
        return res.status(401).json({ message: 'Não autorizado, sem token.' });
    }
};

// MIDDLEWARE: Autorização (Verifica o papel/role)
const authorizeRole = (roles) => (req, res, next) => {
    // req.user foi definido pelo middleware protectRoute
    if (!roles.includes(req.user.role)) {
        return res.status(403).json({ 
            message: `Acesso negado. Apenas usuários com o papel: ${roles.join(', ')} podem realizar esta ação.`
        });
    }
    next();
};


// =======================================================
// === 2. ROTAS DE AUTENTICAÇÃO ===
// =======================================================

// ROTA: POST /login (Autentica e emite JWT)
app.post('/login', async (req, res) => {
    const { email, senha } = req.body;

    if (!email || !senha) {
        return res.status(400).json({ message: "Email e senha são obrigatórios." });
    }

    try {
        const user = await User.findOne({ email });

        if (user && (await user.matchPassword(senha))) {
            // Sucesso: Gera e envia o token
            const token = generateToken(user._id, user.role);
            return res.status(200).json({
                _id: user._id,
                nome: user.nome,
                email: user.email,
                role: user.role,
                token: token, // O front-end PRECISA salvar este token
            });
        } else {
            return res.status(401).json({ message: "Email ou senha incorretos." });
        }
    } catch (error) {
        console.error("Erro na tentativa de login:", error);
        return res.status(500).json({ message: "Erro interno do servidor." });
    }
});

// =======================================================
// === 3. ROTAS DE CURSOS (CRUD) ===
// =======================================================

// ROTA: GET /cursos (Pública)
app.get('/cursos', async (req, res) => {
    try {
        const cursos = await Course.find({});
        res.json(cursos);
    } catch (error) {
        console.error("Erro ao buscar cursos:", error);
        res.status(500).json({ message: "Erro interno ao buscar cursos." });
    }
});


// ROTA: POST /cursos (Protegida: Admin ou Professor)
app.post(
    '/cursos',
    protectRoute, // Verifica se o token é válido
    authorizeRole(['admin', 'professor']), // Verifica o papel
    upload.single('imagem_upload'),
    body('titulo').notEmpty().withMessage('O título é obrigatório.'),
    // ... (outras validações)
    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            if (req.file) fs.unlink(req.file.path, () => {});
            return res.status(400).json({ errors: errors.array() });
        }

        try {
            const novoCurso = new Course({
                titulo: req.body.titulo,
                descricao: req.body.descricao,
                instrutor_id: req.user.id, // Usa o ID do usuário logado como instrutor_id
                preco: parseFloat(req.body.preco || 0),
                data_publicacao: req.body.data_publicacao,
                imagem: req.file ? `/uploads/${req.file.filename}` : req.body.imagem || null
            });
            
            const cursoSalvo = await novoCurso.save();
            res.status(201).json({ message: 'Curso criado com sucesso!', curso: cursoSalvo });

        } catch (error) {
             if (req.file) fs.unlink(req.file.path, () => {});
             console.error("Erro ao criar curso:", error);
             res.status(500).json({ message: "Erro interno ao criar curso." });
        }
    }
);

// ROTA: DELETE /cursos/:id (Protegida: Admin)
app.delete('/cursos/:id', protectRoute, authorizeRole(['admin']), async (req, res) => {
    const cursoId = req.params.id; // No MongoDB, o ID é a string do ObjectId

    try {
        const curso = await Course.findById(cursoId);

        if (!curso) {
            return res.status(404).json({ message: "Curso não encontrado." });
        }

        // Deleta a imagem se for um upload local
        if (curso.imagem && curso.imagem.startsWith('/uploads/')) {
            const imagePath = path.join(__dirname, curso.imagem);
            fs.unlink(imagePath, (err) => {
                if (err) console.error(`AVISO: Erro ao deletar arquivo de imagem: ${imagePath}`, err);
            });
        }
        
        await Course.findByIdAndDelete(cursoId);
        return res.status(204).send();

    } catch (error) {
        // Trata erros de ID inválido (formato) ou outros erros de DB
        if (error.kind === 'ObjectId') {
             return res.status(400).json({ message: "ID de curso inválido." });
        }
        console.error("Erro ao excluir curso:", error); 
        return res.status(500).json({ message: "Erro interno do servidor ao excluir curso." });
    }
});