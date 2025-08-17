import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import userModel from '../model/userModel.js';
import transporter from '../config/nodemailer.js'
export const register = async(req,res)=>{
    const{name, email,password} = req.body;
    if(!name || !email || !password){
        return res.json({success: false, message: 'Missing Details'})
    }
    try{
        const existingUser = await userModel.findOne({email});
        if(existingUser){
            return res.json({success: false, message: 'User already exists'});
        }
        const hashedPassword = await bcrypt.hash(password, 10);
        const user = new userModel({name,email,password:hashedPassword});
        await user.save();

        const token = jwt.sign({id: user._id}, process.env.JWT_SECRET, {expiresIn: '7d'});
        res.cookie('token', token, {httpOnly: true, 
            secure: process.env.NODE_ENV === 'production',
            sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
            maxAge: 7*24*60*60*1000 //7days
        });

        const mailOptions = {
            from: process.env.SENDER_EMAIL,
            to: email,
            subject: 'Welcome to Mern_auth.',
            text: `welcome to Mern_auth, ${name}! Your account has been created successfully.`
        }
        await transporter.sendMail(mailOptions, (error, info) => {
    if (error) {
        console.error("Email send failed:", error);
    } else {
        console.log("Email sent:", info.response);
    }
});

        res.json({success: true, message: 'Registration successful'});

    } catch(error){
        res.json({success: false, message: error.message});
    }
     
}

export const login = async(req,res)=>{
    const {email, password} = req.body;
    if(!email || !password){
        return res.json({success: false, message: 'Missing Details'})
    }
    try{
        const user = await userModel.findOne({email});
        if(!user){
            return res.json({success: false, message: 'User not found'});
        }
        const isMatch = await bcrypt.compare(password, user.password);
        if(!isMatch){
            return res.json({success: false, message: 'Invalid credentials'});
        }   
        const token = jwt.sign({id: user._id}, process.env.JWT_SECRET, {expiresIn: '7d'});
        res.cookie('token', token, {httpOnly: true, 
            secure: process.env.NODE_ENV === 'production',
            sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
            maxAge: 7*24*60*60*1000 //7days
        });
        return res.json({success: true, message: 'Login successful'});
    } catch(error){
        res.json({success: false, message: error.message});
    } 
}

export const logout = async(req,res)=>{
    try{
        res.clearCookie('token', {httpOnly: true, 
            secure: process.env.NODE_ENV === 'production',
            sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict'});
        return res.json({success: true, message: 'Logout successful'});
    }
    catch(error){
        return res.json({success: false, message: error.message});
    }
}

export const sendVerifyOtp = async(req,res)=>{
    try{
        const userId = req.userId;;
        const user = await userModel.findById(userId);
        if(user.isAccountVerified){
            return res.json({success: false, message: 'Account already verified'});
        }
        const otp =  String(Math.floor(Math.random()* 900000));
         user.verifyOtp = otp;
         user.verifyOtpExpiryAt = Date.now() + 10*60*1000; //10 minutes
         await user.save();
         const mailOptions = {
            from: process.env.SENDER_EMAIL,
            to: user.email,
            subject: 'Account verification otp',
            text: `your account verification otp is ${otp}. It is valid for 10 minutes.`
        }
        await transporter.sendMail(mailOptions);
        return res.json({success: true, message: 'Verification OTP sent to your email'})
    }
    catch(error){
        return res.json({success: false, message: error.message});
    }
    
}

export const verifyEmail = async(req,res) =>{
    const {otp} = req.body;
    const userId = req.userId;
    if(!userId || !otp){
        return res.json({success: false, message: 'Missing Details'});
    }
    
    try{
        const user = await userModel.findById(userId);
        if(user==='' || user.verifyOtp !== otp){
            // console.log("Saved OTP:", user?.verifyOtp);
            // console.log("User entered OTP:", otp);

            return res.json({success: false, message: 'Invalid OTP'});
        }
        if(user.verifyOtpExpiryAt < Date.now()){
            return res.json({success: false, message: 'OTP expired'});
        }
        user.isAccountVerified = true;
        user.verifyOtp = '';
        user.verifyOtpExpiryAt = 0;
        await user.save();

        return res.json({success: true, message:'Email verified succesfully'})



    }
    catch(error){
        return res.json({success: false, message: error.message});
    }

}

export const isAuthenticated = async(req,res) =>{
    try {
        return res.json({success:true});
        
    } catch (error) {
        return res.json({success:false, message:error.message});
        
    }
}

export const sendResetOtp = async(req,res)=>{
    const {email} = req.body;
    if(!email){
            return res.json({success:false,message: 'Email is required'});
        }
    try {
        const user = await userModel.findOne({email});
        if(!user){
            return res.json({success:false,message:'user not found'});
        }
        const otp =  String(Math.floor(Math.random()* 900000));
         user.resetOtp = otp;
         user.resetOtpExpiryAt = Date.now() + 20*60*1000; //20 minutes
         await user.save();
         const mailOptions = {
            from: process.env.SENDER_EMAIL,
            to: user.email,
            subject: 'Reset password otp',
            text: `your otp for resetting password is ${otp}. It is valid for 10 minutes.`
        }
        await transporter.sendMail(mailOptions);
         return res.json({success:true,message:'otp sent to your mail'});
        
        
    } catch (error) {
        return res.json({success:false,message:error.message});
        
    }
}

export const resetPassword = async(req,res)=>{
    const {email,otp,password} = req.body;
    if(!email || !otp || !password){
        return res.json({success:false,message:'missing details'});
    }
    try {
        const user = await userModel.findOne({email});
        if(!user){
            return res.json({success:false,message:'user not found'});
        }
        if(user.resetOtp ==='' || user.resetOtp!==otp){
            return res.json({success:false,message:'Invalid otp'});
        }
        
        if(user.resetOtpExpiryAt <Date.now()){
             return res.json({success:false,message:'otp expired'});
        }
        const hashedPassword = await bcrypt.hash(password,10);
        user.password = hashedPassword;
        user.resetOtp='';
        user.resetOtpExpiryAt=0;
        await user.save();
         return res.json({success:false,message:'Password has been successfullly rest'});

        
    } catch (error) {
        return res.json({success:true,message:error.message});
    }
}
