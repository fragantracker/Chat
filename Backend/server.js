const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const cors = require('cors');
require('dotenv').config();

const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

// Middleware
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads'));

app.use(express.static(path.join(__dirname, '../Frontend/public')));

// MongoDB Connection (MongoDB Atlas free tier)
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/wavechat';
mongoose.connect(MONGODB_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
});

// User Schema
const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  uniqueId: { type: String, required: true, unique: true },
  avatar: { type: String, default: '' },
  status: { type: String, default: 'Hey there! I am using WaveChat' },
  lastSeen: { type: Date, default: Date.now },
  isOnline: { type: Boolean, default: false }
}, { timestamps: true });

// Chat Schema
const chatSchema = new mongoose.Schema({
  type: { type: String, enum: ['direct', 'group'], required: true },
  name: { type: String },
  description: { type: String },
  participants: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  admin: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  avatar: { type: String, default: '' }
}, { timestamps: true });

// Message Schema
const messageSchema = new mongoose.Schema({
  chat: { type: mongoose.Schema.Types.ObjectId, ref: 'Chat', required: true },
  sender: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  content: { type: String },
  type: { 
    type: String, 
    enum: ['text', 'image', 'video', 'audio', 'file'], 
    default: 'text' 
  },
  fileUrl: { type: String },
  fileName: { type: String },
  fileSize: { type: Number },
  readBy: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }]
}, { timestamps: true });

const User = mongoose.model('User', userSchema);
const Chat = mongoose.model('Chat', chatSchema);
const Message = mongoose.model('Message', messageSchema);

// File upload configuration
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    cb(null, Date.now() + '-' + file.originalname);
  }
});

const upload = multer({
  storage: storage,
  limits: { fileSize: 10 * 1024 * 1024 }, // 10MB limit
  fileFilter: (req, file, cb) => {
    const allowedTypes = /jpeg|jpg|png|gif|mp4|avi|mov|mp3|wav|pdf|doc|docx/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = allowedTypes.test(file.mimetype);
    
    if (mimetype && extname) {
      return cb(null, true);
    } else {
      cb(new Error('Invalid file type'));
    }
  }
});

// Generate unique ID
function generateUniqueId() {
  return Math.random().toString(36).substring(2, 10).toUpperCase();
}

// Authentication middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, process.env.JWT_SECRET || 'your-secret-key', (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid token' });
    }
    req.user = user;
    next();
  });
};

// Routes

// Register
app.post('/api/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Check if user exists
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ error: 'User already exists' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user
    const user = new User({
      name,
      email,
      password: hashedPassword,
      uniqueId: generateUniqueId(),
      avatar: name.charAt(0).toUpperCase()
    });

    await user.save();

    // Generate token
    const token = jwt.sign(
      { userId: user._id, email: user.email },
      process.env.JWT_SECRET || 'your-secret-key',
      { expiresIn: '24h' }
    );

    res.status(201).json({
      message: 'User created successfully',
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        uniqueId: user.uniqueId,
        avatar: user.avatar
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error: ' + error.message });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // Find user
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }

    // Check password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }

    // Update online status
    user.isOnline = true;
    user.lastSeen = new Date();
    await user.save();

    // Generate token
    const token = jwt.sign(
      { userId: user._id, email: user.email },
      process.env.JWT_SECRET || 'your-secret-key',
      { expiresIn: '24h' }
    );

    res.json({
      message: 'Login successful',
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        uniqueId: user.uniqueId,
        avatar: user.avatar,
        status: user.status,
        isOnline: user.isOnline
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error: ' + error.message });
  }
});

// Get user by unique ID
app.get('/api/user/:uniqueId', authenticateToken, async (req, res) => {
  try {
    const user = await User.findOne({ uniqueId: req.params.uniqueId })
      .select('-password');
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json({ user });
  } catch (error) {
    res.status(500).json({ error: 'Server error: ' + error.message });
  }
});

// Create direct chat
app.post('/api/chat/direct', authenticateToken, async (req, res) => {
  try {
    const { recipientId } = req.body;
    
    // Find recipient by unique ID
    const recipient = await User.findOne({ uniqueId: recipientId });
    if (!recipient) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Handle client-side routing - serve index.html for all other routes
    app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, '../Frontend/public/index.html'));
    });

    // Check if chat already exists
    const existingChat = await Chat.findOne({
      type: 'direct',
      participants: { $all: [req.user.userId, recipient._id] }
    }).populate('participants', 'name uniqueId avatar');

    if (existingChat) {
      return res.json({ chat: existingChat });
    }

    // Create new chat
    const chat = new Chat({
      type: 'direct',
      participants: [req.user.userId, recipient._id]
    });

    await chat.save();
    await chat.populate('participants', 'name uniqueId avatar');

    res.status(201).json({ chat });
  } catch (error) {
    res.status(500).json({ error: 'Server error: ' + error.message });
  }
});

// Create group chat
app.post('/api/chat/group', authenticateToken, async (req, res) => {
  try {
    const { name, description, participantIds } = req.body;
    
    // Convert unique IDs to user IDs
    const participants = await User.find({ 
      uniqueId: { $in: participantIds } 
    }).select('_id');
    
    const participantUserIds = participants.map(p => p._id);
    participantUserIds.push(req.user.userId); // Add creator

    const chat = new Chat({
      type: 'group',
      name,
      description,
      participants: participantUserIds,
      admin: req.user.userId
    });

    await chat.save();
    await chat.populate('participants', 'name uniqueId avatar');
    await chat.populate('admin', 'name uniqueId avatar');

    res.status(201).json({ chat });
  } catch (error) {
    res.status(500).json({ error: 'Server error: ' + error.message });
  }
});

// Get user chats
app.get('/api/chats', authenticateToken, async (req, res) => {
  try {
    const chats = await Chat.find({
      participants: req.user.userId
    })
    .populate('participants', 'name uniqueId avatar isOnline lastSeen')
    .populate('admin', 'name uniqueId avatar')
    .sort({ updatedAt: -1 });

    // Get last message for each chat
    const chatsWithLastMessage = await Promise.all(
      chats.map(async (chat) => {
        const lastMessage = await Message.findOne({ chat: chat._id })
          .sort({ createdAt: -1 })
          .populate('sender', 'name uniqueId avatar');
        
        return {
          ...chat.toObject(),
          lastMessage: lastMessage || null
        };
      })
    );

    res.json({ chats: chatsWithLastMessage });
  } catch (error) {
    res.status(500).json({ error: 'Server error: ' + error.message });
  }
});

// Get chat messages
app.get('/api/chat/:chatId/messages', authenticateToken, async (req, res) => {
  try {
    const { chatId } = req.params;
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 50;

    // Verify user is participant of the chat
    const chat = await Chat.findOne({
      _id: chatId,
      participants: req.user.userId
    });

    if (!chat) {
      return res.status(403).json({ error: 'Access denied' });
    }

    const messages = await Message.find({ chat: chatId })
      .populate('sender', 'name uniqueId avatar')
      .sort({ createdAt: -1 })
      .limit(limit)
      .skip((page - 1) * limit);

    // Mark messages as read
    await Message.updateMany(
      { 
        chat: chatId, 
        sender: { $ne: req.user.userId },
        readBy: { $ne: req.user.userId }
      },
      { $addToSet: { readBy: req.user.userId } }
    );

    res.json({ messages: messages.reverse() });
  } catch (error) {
    res.status(500).json({ error: 'Server error: ' + error.message });
  }
});

// File upload
app.post('/api/upload', authenticateToken, upload.single('file'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded' });
    }

    const fileType = getFileType(req.file.mimetype);
    
    res.json({
      fileUrl: `/uploads/${req.file.filename}`,
      fileName: req.file.originalname,
      fileSize: req.file.size,
      type: fileType
    });
  } catch (error) {
    res.status(500).json({ error: 'Upload failed: ' + error.message });
  }
});

function getFileType(mimetype) {
  if (mimetype.startsWith('image/')) return 'image';
  if (mimetype.startsWith('video/')) return 'video';
  if (mimetype.startsWith('audio/')) return 'audio';
  return 'file';
}

// Socket.io for real-time messaging
const onlineUsers = new Map();

io.on('connection', (socket) => {
  console.log('User connected:', socket.id);

  // User joins
  socket.on('user_online', async (userId) => {
    onlineUsers.set(userId, socket.id);
    socket.userId = userId;

    // Update user status in database
    await User.findByIdAndUpdate(userId, { 
      isOnline: true,
      lastSeen: new Date()
    });

    // Notify others
    socket.broadcast.emit('user_status_change', {
      userId,
      isOnline: true
    });
  });

  // Join chat room
  socket.on('join_chat', (chatId) => {
    socket.join(chatId);
  });

  // Leave chat room
  socket.on('leave_chat', (chatId) => {
    socket.leave(chatId);
  });

  // Send message
  socket.on('send_message', async (data) => {
    try {
      const { chatId, content, type, fileUrl, fileName, fileSize } = data;
      
      const message = new Message({
        chat: chatId,
        sender: socket.userId,
        content,
        type: type || 'text',
        fileUrl,
        fileName,
        fileSize,
        readBy: [socket.userId]
      });

      await message.save();
      await message.populate('sender', 'name uniqueId avatar');
      
      // Update chat's updatedAt
      await Chat.findByIdAndUpdate(chatId, { updatedAt: new Date() });

      // Send to all users in the chat
      io.to(chatId).emit('receive_message', message);

      // Send notification to other users
      const chat = await Chat.findById(chatId).populate('participants', '_id');
      chat.participants.forEach(participant => {
        if (participant._id.toString() !== socket.userId) {
          const userSocketId = onlineUsers.get(participant._id.toString());
          if (userSocketId) {
            io.to(userSocketId).emit('new_message_notification', {
              chatId,
              message: message.content,
              sender: message.sender.name
            });
          }
        }
      });

    } catch (error) {
      socket.emit('message_error', { error: error.message });
    }
  });

  // Typing indicator
  socket.on('typing_start', (data) => {
    socket.to(data.chatId).emit('user_typing', {
      userId: socket.userId,
      userName: data.userName
    });
  });

  socket.on('typing_stop', (data) => {
    socket.to(data.chatId).emit('user_stop_typing', {
      userId: socket.userId
    });
  });

  // Message read receipt
  socket.on('mark_messages_read', async (data) => {
    try {
      const { chatId } = data;
      
      await Message.updateMany(
        { 
          chat: chatId, 
          sender: { $ne: socket.userId },
          readBy: { $ne: socket.userId }
        },
        { $addToSet: { readBy: socket.userId } }
      );

      socket.to(chatId).emit('messages_read', {
        chatId,
        userId: socket.userId
      });
    } catch (error) {
      console.error('Error marking messages as read:', error);
    }
  });

  // Disconnect
  socket.on('disconnect', async () => {
    console.log('User disconnected:', socket.id);
    
    if (socket.userId) {
      onlineUsers.delete(socket.userId);

      // Update user status in database
      await User.findByIdAndUpdate(socket.userId, { 
        isOnline: false,
        lastSeen: new Date()
      });

      // Notify others
      socket.broadcast.emit('user_status_change', {
        userId: socket.userId,
        isOnline: false,
        lastSeen: new Date()
      });
    }
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  console.log(`Make sure to create an 'uploads' folder for file storage`);
});